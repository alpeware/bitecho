(ns bitecho.light-node.runtime
  "Shared pure Sans-IO `.cljc` runtime lifecycle & command-routing helpers for
   Bitecho light nodes (`BIP-037` Wave 6 §B / §A4 Shell Diet; Rules 2, 4, 5).
   Eliminates cross-shell duplication between `bitecho.node-main` (Node.js) and
   `bitecho.shell.light-node` (JVM) across `run-serve!`, `run-one-shot!`,
   `handle-serve-line!`, `dial-p2p-peer!`, `route-net-envelope!`, and
   `run-auto-sync-tick!`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.state.root :as state-root]
            [bitecho.sync.core :as sync-core]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.string :as str]
            [datachannel.mdns :as mdns]))

(def ^:private inc0 (fnil inc 0))
(defn- non-blank-str? [x] (and (string? x) (not (str/blank? x))))
(defn- kget
  "CLJS-safe (`sorted-map`-safe) multi-key lookup helper (returns first present non-nil value across `ks`, preserving `false`)."
  [m & ks]
  (when (map? m)
    (reduce (fn [_ k]
              (let [v (try (when (contains? m k) (get m k))
                           (catch #?(:clj ClassCastException :cljs :default) _ nil))]
                (when (some? v)
                  (reduced v))))
            nil
            ks)))

;; =============================================================================
;; 1. Startup State Hydration & Security-Flags Echo (`run-serve!` + `run-one-shot!`)
;; =============================================================================

(def reconcile-network-genesis-cid
  "Pure Sans-IO Option B genesis-CID cache reconciler (delegates to `hub-pers/reconcile-network-genesis-cid`)."
  hub-pers/reconcile-network-genesis-cid)

(defn hydrate-startup-state
  "Pure startup state hydration shared by `run-serve!` and `run-one-shot!` across
   JVM and Node.js shells.
   Reconciles persisted `loaded-state` (or initializes fresh state via
   `hub-pers/init-light-state`), applies bootstrap economy/policy fields,
   reconciles trusted DAC anchors, and constructs the canonical
   `startup-security-flags` stderr event.
   Returns:
   - On cross-network subnet block: `{:ok? false :blocked-event {...}}`
   - On success: `{:ok? true :state st :stdout-events [...] :security-flags-event {...} :needs-save? bool}`"
  ([loaded-state identity bootstrap opts]
   (hydrate-startup-state loaded-state identity bootstrap opts nil))
  ([loaded-state identity bootstrap opts reconcile-opts]
   (let [reconciled-res (when loaded-state
                          (if reconcile-opts
                            (hub-dispatch/reconcile-startup-subnet-id
                             loaded-state
                             (:subnet-id opts)
                             (:subscribe-subnets opts)
                             reconcile-opts)
                            (hub-dispatch/reconcile-startup-subnet-id
                             loaded-state
                             (:subnet-id opts)
                             (:subscribe-subnets opts))))]
     (if (and reconciled-res (false? (:ok? reconciled-res)))
       {:ok? false
        :blocked-event {"event" "cross-network-subnet-switch-blocked"
                        "ok" false
                        "error" "cross-network-subnet-switch-blocked"
                        "from" (:subnet-id loaded-state)
                        "to" (:subnet-id opts)}}
       (let [loaded-reconciled (if reconciled-res (:state reconciled-res) loaded-state)
             base-state (or (when loaded-reconciled
                              (cond-> loaded-reconciled
                                (some? (:autonomous? opts)) (assoc :autonomous? (boolean (:autonomous? opts)))
                                (seq (:nodes bootstrap)) (assoc :bootstrap bootstrap)
                                (:directory-pubkey bootstrap) (assoc :trusted-directory-pubkey (:directory-pubkey bootstrap))
                                (contains? opts :trusted-directory-pubkeys) (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys opts))
                                (:trusted-dac-anchors opts) (assoc :trusted-dac-anchors (:trusted-dac-anchors opts))
                                (:fingerprint identity) (assoc :fingerprint (:fingerprint identity))
                                (:ice-creds identity) (assoc :ice-creds (:ice-creds identity))
                                (:principal-id identity) (assoc :principal-id (:principal-id identity))
                                (:sig-alg identity) (assoc :sig-alg (:sig-alg identity))
                                (:kem-keys identity) (assoc :kem-keys (:kem-keys identity))
                                (:kem-keys opts) (assoc :kem-keys (:kem-keys opts))
                                true (assoc :crypto-suites (if (seq (:crypto-suites opts))
                                                             (vec (:crypto-suites opts))
                                                             sealed/default-crypto-suites))))
                            (hub-pers/init-light-state
                             identity
                             (cond-> {:bootstrap bootstrap
                                      :autonomous? (boolean (:autonomous? opts false))}
                               (:subnet-id opts) (assoc :subnet-id (:subnet-id opts))
                               (some? (:subscribe-subnets opts)) (assoc :subscribe-subnets (:subscribe-subnets opts))
                               (:trusted-dac-anchors opts) (assoc :trusted-dac-anchors (:trusted-dac-anchors opts))
                               (contains? opts :trusted-directory-pubkeys) (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys opts))
                               (:kem-keys opts) (assoc :kem-keys (:kem-keys opts)))))
             initial-state-raw (cond-> (assoc base-state :max-epoch-skew (long (or (:max-epoch-skew opts) (:max-epoch-skew base-state) 15)))
                                 (contains? bootstrap :economy-enabled?) (assoc :economy-enabled? (boolean (:economy-enabled? bootstrap)))
                                 (:burn-floor bootstrap) (assoc :burn-floor (long (:burn-floor bootstrap)))
                                 (:min-signaling-burn bootstrap) (assoc :min-signaling-burn (long (:min-signaling-burn bootstrap)))
                                 (:pin-version opts) (assoc :pin-version (:pin-version opts))
                                 (:auto-update-pointer opts) (assoc :auto-update-pointer (:auto-update-pointer opts))
                                 (seq (:trusted-deploy-authorities opts)) (assoc :trusted-deploy-authorities (:trusted-deploy-authorities opts))
                                 (contains? opts :trusted-directory-pubkeys) (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys opts))
                                 (:principal-id opts) (assoc :principal-id (:principal-id opts))
                                 (:sig-alg opts) (assoc :sig-alg (:sig-alg opts))
                                 (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                                 (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts)))
                                 (contains? opts :envelope-v2-read?) (assoc :envelope-v2-read? (boolean (:envelope-v2-read? opts)))
                                 (contains? opts :envelope-v2-emit?) (assoc :envelope-v2-emit? (boolean (:envelope-v2-emit? opts)))
                                 (contains? opts :envelope-v2-pin-enforce?) (assoc :envelope-v2-pin-enforce? (boolean (:envelope-v2-pin-enforce? opts)))
                                 (contains? opts :envelope-v2-explicit-cli-keys) (assoc :envelope-v2-explicit-cli-keys (set (:envelope-v2-explicit-cli-keys opts))))
             dac-rec (flags/reconcile-trusted-dac-anchors initial-state-raw
                                                          (:trusted-dac-anchors-spec opts)
                                                          (:trusted-dac-anchors bootstrap))
             gen-rec (reconcile-network-genesis-cid (:state dac-rec)
                                                    (or (:network-genesis-cid opts)
                                                        (:network-genesis-cid bootstrap)))
             st (:state gen-rec)
             sec-echo (flags/security-flags->wire
                       (flags/build-security-flags-echo
                        {:subnet-id (:subnet-id st)
                         :subnet-id-overridden? (boolean (:subnet-id-overridden? st false))
                         :trusted-dac-anchors (:trusted-dac-anchors st)
                         :trusted-dac-anchors-provenance (:trusted-dac-anchors-provenance st)
                         :trusted-deploy-authorities (:trusted-deploy-authorities st)
                         :pin-version (:pin-version st)
                         :auto-update-pointer (:auto-update-pointer st)
                         :keystore-security-tier (:keystore-security-tier st)
                         :principal-id (:principal-id st)
                         :sig-alg (:sig-alg st)
                         :require-pqc-identity? (:require-pqc-identity? st)
                         :require-pqc? (:require-pqc? st)
                         :envelope-v2-read? (if (contains? st :envelope-v2-read?)
                                              (boolean (:envelope-v2-read? st))
                                              true)
                         :envelope-v2-emit? (if (contains? st :envelope-v2-emit?)
                                              (boolean (:envelope-v2-emit? st))
                                              true)
                         :envelope-v2-pin-enforce? (if (contains? st :envelope-v2-pin-enforce?)
                                                     (boolean (:envelope-v2-pin-enforce? st))
                                                     true)}))
             stdout-evs (into (into (vec (when (and reconciled-res (:reconciled? reconciled-res))
                                           (:stdout-events reconciled-res)))
                                    (:stdout-events dac-rec))
                              (:stdout-events gen-rec))]
         {:ok? true
          :state st
          :stdout-events stdout-evs
          :effects (:effects gen-rec)
          :security-flags-event {"event" "startup-security-flags" "security_flags" sec-echo}
          :needs-save? (boolean (or (and reconciled-res (:reconciled? reconciled-res)) (seq (:effects dac-rec)) (kget gen-rec :cleared? :recorded?)))})))))

;; =============================================================================
;; 2. Relay URL & Command Execution Classification (`handle-serve-line!` + `run-one-shot!`)
;; =============================================================================

(defn resolve-effective-relay-url
  "Resolves the effective normalized relay base URL from CLI opts, validated `--relay-urls` pool
   (first valid `http(s)://` URL when `--relay-url` is omitted), environment, bootstrap descriptor,
   or canonical `bitecho.org` default."
  [opts bootstrap env-relay-url]
  (let [pool-first (some relay/normalize-valid-relay-url
                         (kget opts :relay-urls :relay_urls))
        raw (or (kget opts :relay-url :relay_url) (get-in opts [:relay :url]) pool-first env-relay-url (:relay-url bootstrap) (get-in bootstrap [:relay :url]) (when (= "bitecho.org" (:domain bootstrap)) "https://ns1.bitecho.org"))]
    (when (non-blank-str? raw)
      (relay/normalize-relay-base-url raw))))

(defn effective-artifact-domain-verb
  "Maps canonical alias verbs (`put`/`get`/`list`) with artifact/storage targets
   to their domain verb string."
  [verb cmd-map]
  (let [v (str (or verb (when (map? cmd-map) (get cmd-map "cmd")) ""))]
    (case v
      "put" (if (kget cmd-map "path" :path) "artifact-put" "storage-put")
      "get" (if (kget cmd-map "path" :path "cid" :cid) "artifact-get" "storage-get")
      "list" (if (kget cmd-map "prefix" :prefix) "artifact-list" "storage-list")
      v)))

(def shuttle-verbs
  "Set of offline shuttle/airgap CLI verbs."
  #{"export-offer" "export-poll" "export-ack" "export-reveal"
    "export-p2p-offer" "export-p2p-answer" "export-send"
    "import-envelope" "import-poll" "import"})

(def stage-c-verbs
  "Set of BIP-022 Stage C backup/identity verbs."
  #{"backup-put" "backup-restore" "identity-migrate" "rotate-principal"
    "provision-kem-keys" "rotate-kem-keys"})

(def relay-poll-verbs
  "Set of CLI verbs that trigger an immediate relay poll in one-shot mode."
  #{"inbox" "wait" "accept" "rendezvous-accept" "send"
    "p2p-offer" "p2p-answer" "close" "sync-account"
    "account" "escrows"})

(defn classify-command-execution
  "Pure classifier shared by `handle-serve-line!` and `run-one-shot!` across shells.
   Determines sync/poll/stage-c/networked-put flags without side effects."
  [verb cmd-map opts effective-relay-url]
  (let [v (str (or verb ""))
        m (if (map? cmd-map) cmd-map {})
        eff-domain-verb (effective-artifact-domain-verb v m)
        local-only? (boolean (kget m "local_only" "local-only" :local-only))
        shuttle-verb? (contains? shuttle-verbs v)
        sync-explicit? (boolean (or (:sync? opts) (kget m "sync" :sync?)))
        sync-wanted? (if shuttle-verb?
                       sync-explicit?
                       (or (boolean (:auto-sync? opts))
                           (and (= v "sync-account")
                                (nil? (get m "balance"))
                                (nil? (get m "snapshots"))
                                (nil? (get m "snapshot")))
                           (and (= v "account") sync-explicit?)
                           (and (= v "escrows") sync-explicit?)))
        poll-verb? (boolean (and (not (:no-poll? opts))
                                 effective-relay-url
                                 (not= (:connect? opts) false)
                                 (or (contains? relay-poll-verbs v)
                                     (and (= v "status")
                                          (or (:sync? opts) (get m "sync") (:poll? opts) (get m "poll"))))))]
    {:eff-domain-verb eff-domain-verb
     :shuttle-verb? shuttle-verb?
     :sync-wanted? sync-wanted?
     :poll-verb? poll-verb?
     :stage-c-verb? (contains? stage-c-verbs v)
     :faucet-claim-verb? (= "faucet-claim" v)
     :statusz-verb? (= "statusz" v)
     :vcs-verb? (= "vcs" eff-domain-verb)
     :chunked-artifact-put-verb? (= "artifact-put-chunked" eff-domain-verb)
     :chunked-artifact-get-verb? (= "artifact-get-chunked" eff-domain-verb)
     :storage-put-net? (and (= eff-domain-verb "storage-put") (not local-only?))
     :artifact-put-net? (and (= eff-domain-verb "artifact-put") (not local-only?))
     :directory-fetch? (and (contains? #{"directory-lookup" "directory-verify"} v)
                            (not (contains? m "descriptor"))
                            (not (contains? m :descriptor)))}))

(def ^:const default-mcp-wait-max-timeout-ms
  "Default maximum wait budget (ms) for standalone MCP `wait` relay polling."
  30000)

(def ^:const default-mcp-wait-poll-interval-ms
  "Default polling interval (ms) between relay polls during standalone MCP `wait`."
  1000)

(defn resolve-mcp-wait-budget-ms
  "Pure helper clamping standalone MCP `wait` timeout to `[0, max-timeout-ms]`
   so standalone MCP never hangs indefinitely without an attached daemon."
  [cmd-map opts]
  (let [max-ms (long (max 0 (or (:mcp-wait-max-timeout-ms opts) default-mcp-wait-max-timeout-ms)))
        raw-ms (or (kget cmd-map "timeout_ms" "timeout-ms" :timeout-ms) (:timeout-ms opts) max-ms)
        parsed (cond
                 (number? raw-ms) (long raw-ms)
                 (string? raw-ms) (try #?(:clj (Long/parseLong (str/trim raw-ms))
                                          :cljs (let [n (js/parseInt (str/trim raw-ms) 10)]
                                                  (if (js/isNaN n) max-ms n)))
                                       (catch #?(:clj Throwable :cljs :default) _ max-ms))
                 :else max-ms)]
    (long (max 0 (min max-ms parsed)))))

(defn plan-mcp-wait-poll
  "Pure planner for bounded standalone MCP `wait` relay polling.
   Given `{:verb :resp :remaining-ms :poll-interval-ms :has-poller? :peek?}`,
   returns `{:continue? bool :delay-ms long :next-remaining-ms long}`."
  [{:keys [verb resp remaining-ms poll-interval-ms has-poller? peek?]}]
  (let [rem-ms (long (or remaining-ms 0))
        interval (long (max 1 (or poll-interval-ms default-mcp-wait-poll-interval-ms)))
        events (when (map? resp) (kget resp "events" :events))
        waiting? (and (map? resp)
                      (true? (kget resp "ok" :ok))
                      (or (true? (kget resp "park" :park))
                          (true? (kget resp "timeout" :timeout))))
        continue? (boolean (and (= "wait" (str (or verb "")))
                                waiting?
                                (empty? events)
                                has-poller?
                                (not peek?)
                                (pos? rem-ms)))]
    (if continue?
      (let [delay-ms (long (min interval rem-ms))]
        {:continue? true
         :delay-ms delay-ms
         :next-remaining-ms (long (- rem-ms delay-ms))})
      {:continue? false
       :delay-ms 0
       :next-remaining-ms (long (max 0 rem-ms))})))

(defn compute-mcp-poll-subnets
  "Pure helper returning the sorted, deduplicated vector of subnet IDs to poll
   for a standalone MCP command: `effective-subscribed-subnets` union any
   explicit `subnet_id` on `cmd-map`."
  [state cmd-map]
  (let [base (set (or (hub-dispatch/effective-subscribed-subnets state) []))
        explicit (when (map? cmd-map)
                   (kget cmd-map "subnet_id" "subnet-id" :subnet-id "subnet" :subnet))
        merged (cond-> base
                 (and (some? explicit) (not (str/blank? (str explicit))))
                 (conj (str/trim (str explicit))))]
    (vec (sort merged))))

(defn build-node-spawn-args
  "Pure helper constructing Node.js child-process argv (`[...exec-argv script ...subcommand-args]`),
   forwarding non-blank `process.execArgv` flags (e.g. `--expose-gc`, `--experimental-global-webcrypto`)
   ahead of `script` so `--daemon` and auto-update spawns inherit runtime flags."
  [exec-argv script subcommand-args]
  (let [flags (into []
                    (comp (remove nil?)
                          (map str)
                          (remove str/blank?))
                    exec-argv)]
    (into (conj flags (str script)) (or subcommand-args []))))

;; =============================================================================
;; 3. P2P Candidate Filtering, mDNS Query Planning & Envelope Routing (`dial-p2p-peer!` + `route-net-envelope!`)
;; =============================================================================

(defn extract-mdns-queries
  "Returns vector of encoded mDNS query payloads needed for unresolved `.local`
   candidate hostnames in `candidates`."
  [candidates mdns-state]
  (vec
   (keep (fn [cand]
           (let [cand-map (if (map? cand) cand (hub-msg/parse-p2p-candidate cand nil))
                 raw-host (when (map? cand) (kget cand :host :ip))
                 host (or raw-host (when (and cand-map (mdns/mdns-hostname? (:host cand-map))) (:host cand-map)))]
             (when (and host
                        (mdns/mdns-hostname? host)
                        (not (and mdns-state (mdns/lookup-cached-ip mdns-state host))))
               (mdns/encode-mdns-query host))))
         (or candidates []))))

(defn filter-p2p-candidates
  "Parses and filters P2P candidates, dropping proxy-connect candidates when no
   `proxy-url` is configured."
  [candidates mdns-state proxy-url]
  (->> (keep #(hub-msg/parse-p2p-candidate % mdns-state) (or candidates []))
       (remove (fn [c]
                 (and (nil? proxy-url)
                      (or (= :connect (:transport c))
                          (:proxy-connect? c)))))
       vec))

(defn normalize-p2p-https-relay-url
  "Computes the normalized base relay URL for an HTTPS/HTTP P2P candidate leg."
  [cand]
  (let [host (:host cand)
        port (int (or (:port cand) 443))
        transport (or (:transport cand) :https)]
    (relay/normalize-relay-base-url
     (or (:url cand)
         (str (name transport) "://" host ":" port "/relay/v1")))))

(defn build-p2p-channel-state-cmd
  "Builds the canonical `p2p-channel-state` command map for `hub-dispatch/handle-command`."
  [sid connected? {:keys [transport error generation]}]
  (cond-> {"cmd" "p2p-channel-state"
           "session_id" sid
           "connected" (boolean connected?)}
    transport (assoc "transport" (if (keyword? transport) (name transport) (str transport)))
    error (assoc "error" (if (keyword? error) (name error) (str error)))
    (some? generation) (assoc "generation" (long generation))))

(defn plan-net-envelope-route
  "Pure envelope routing planner shared by `route-net-envelope!` across shells.
   Precedence: direct P2P peer > ingress peer > open mesh validators > HTTP relay fallback."
  [env p2p-peers ingress-peers mesh-peers relay-url]
  (let [raw-to (kget env :to :target-pubkey :peer)
        to-pk (when (string? raw-to) (hub-common/normalize-pubkey-hex raw-to))
        p2p-entry (when (and to-pk (map? p2p-peers)) (get p2p-peers to-pk))
        ing-entry (when (and to-pk (map? ingress-peers)) (get ingress-peers to-pk))
        open-mesh (when (map? mesh-peers)
                    (into {} (filter (fn [[_ v]] (and (map? v) (:send-fn v))) mesh-peers)))]
    (cond
      (and p2p-entry (:send-fn p2p-entry))
      {:route :p2p :peer-pk to-pk :entry p2p-entry}

      (and ing-entry (:send-fn ing-entry))
      {:route :ingress :peer-pk to-pk :entry ing-entry}

      (seq open-mesh)
      {:route :mesh :peers open-mesh}

      (non-blank-str? relay-url)
      {:route :relay :relay-url relay-url}

      :else
      {:route :dropped :reason :no-route-available})))

;; =============================================================================
;; 4. Auto-Sync Event Builder (`run-auto-sync-tick!`)
;; =============================================================================

(defn apply-auto-sync-fetch-ok
  "Pure transition for a successful auto-sync tick (`run-auto-sync-tick!`).
   Returns `{:sync-state sync-st' :state state' :effects effs :finalized-epoch fin-ep}`."
  [sync-st state res cur-gen now-ms]
  (let [fin-ep (long (or (get-in state [:account :finalized-epoch]) (:epoch state) 0))
        bal (long (or (get-in state [:account :balance]) 0))
        spend (long (or (get-in state [:account :spendable]) bal 0))
        [sync-st' effs] (sync-core/step-auto-sync sync-st
                                                  {:type :fetch-ok
                                                   :generation cur-gen
                                                   :network-generation (long (or (:network-generation state) 1))
                                                   :now-ms now-ms
                                                   :finalized-epoch fin-ep
                                                   :head-epoch (:head-epoch res)
                                                   :balance bal
                                                   :spendable spend})
        tracker {:last-finalized-epoch (:last-finalized-epoch sync-st')
                 :last-advanced-ms (:last-advanced-ms sync-st')
                 :stalled? (:stalled? sync-st')
                 :stall-started-ms (:stall-started-ms sync-st')
                 :stall-duration-ms (:stall-duration-ms sync-st')}
        state' (cond-> (-> state
                           (assoc :auto-sync-stall-tracker tracker
                                  :auto-sync-last-error (:last-error sync-st'))
                           (assoc-in [:runtime-ctx :sync-state] sync-st'))
                 (:stalled? sync-st')
                 (-> (update-in [:diagnostics :auto-sync-stalled] inc0)
                     (update-in [:diagnostics :finalized-epoch-stalled] inc0)))]
    {:sync-state sync-st'
     :state state'
     :effects effs
     :finalized-epoch fin-ep}))

(defn apply-auto-sync-fetch-error
  "Pure transition for a failed auto-sync tick (`run-auto-sync-tick!`).
   Returns `{:sync-state sync-st' :state state' :effects effs :error err}`."
  [sync-st state err-raw cur-gen now-ms]
  (let [err (str (or err-raw "auto-sync-tick-failed"))
        [sync-st' effs] (sync-core/step-auto-sync sync-st
                                                  {:type :fetch-error
                                                   :generation cur-gen
                                                   :now-ms now-ms
                                                   :error err})
        state' (-> state
                   (assoc :auto-sync-last-error err)
                   (assoc-in [:runtime-ctx :sync-state] sync-st'))]
    {:sync-state sync-st'
     :state state'
     :effects effs
     :error err}))

;; =============================================================================
;; 5. Serve-Line & Delivery Rollback Pure Helpers (`handle-serve-line!`)
;; =============================================================================

(def import-shuttle-verbs
  "Set of offline shuttle import verbs that can defer forwarding."
  #{"import-envelope" "import-poll" "import"})

(defn extract-wait-open-ms
  "Extracts optional `wait_open_ms` / `wait-open-ms` timeout from a command map."
  [cmd-map]
  (long (or (kget cmd-map "wait_open_ms" "wait-open-ms" :wait-open-ms :wait_open_ms) 0)))

(defn extract-cmd-relay-url
  "Resolves the effective relay URL for a command map, falling back to `default-relay-url`."
  [cmd-map default-relay-url]
  (or (kget cmd-map "relay_url" "relay-url" :relay-url) default-relay-url))

(defn extract-cmd-relay-urls
  "Returns a vector of non-blank relay URLs from `cmd-map` and `default-relay-url`."
  [cmd-map default-relay-url]
  (vec (remove str/blank?
               [(get cmd-map "relay_url")
                (get cmd-map "relay-url")
                (:relay-url cmd-map)
                default-relay-url])))

(defn compute-serve-line-net-decision
  "Pure routing decision for `handle-serve-line!` after command execution.
   Returns `{:shuttle-verb? :import-shuttle-verb? :needs-net? :deferred-forward? :has-p2p-env?}`."
  [verb cmd-map res currently-live? has-live-peers?]
  (let [envs (:net-envelopes res)
        has-envs? (boolean (seq envs))
        shuttle-verb? (contains? shuttle-verbs verb)
        import-shuttle-verb? (contains? import-shuttle-verbs verb)
        connect-explicit? (true? (kget cmd-map "connect" :connect))
        shuttle-can-forward? (and import-shuttle-verb?
                                  (or connect-explicit? currently-live? has-live-peers?))
        needs-net? (boolean (and has-envs?
                                 (if shuttle-verb?
                                   (or connect-explicit? shuttle-can-forward?)
                                   true)))]
    {:shuttle-verb? shuttle-verb?
     :import-shuttle-verb? import-shuttle-verb?
     :needs-net? needs-net?
     :deferred-forward? (boolean (and (not needs-net?) import-shuttle-verb? has-envs?))
     :has-p2p-env? (boolean (some #(let [m (meta %)]
                                     (or (:p2p-direct? %) (:p2p-broadcast? %) (kget m :p2p-direct? :p2p-broadcast?)))
                                  envs))}))

(defn merge-p2p-sessions-on-rollback
  "Rolls back light-node state to `prev-state` while preserving any `:p2p` sub-maps
   established in `curr-state`. Marks `:connected? false` and `:connection-error err`
   by default (`:mark-disconnected? true`); pass `{:mark-disconnected? false}` on
   application-level semantic rejections so a healthy transport stays connected."
  ([prev-state curr-state err]
   (merge-p2p-sessions-on-rollback prev-state curr-state err {:mark-disconnected? true}))
  ([prev-state curr-state err {:keys [mark-disconnected?] :or {mark-disconnected? true}}]
   (let [p2p-sess (into {}
                        (keep (fn [[k s]]
                                (when-let [p (:p2p s)]
                                  [k {:p2p p}])))
                        (:sessions curr-state))
         base (merge prev-state
                     (when (seq p2p-sess)
                       {:sessions (merge-with merge (:sessions prev-state) p2p-sess)}))]
     (if mark-disconnected?
       (assoc base
              :connected? false
              :connection-error err)
       base))))

(defn build-control-plane-failure-channels
  "Builds the failed transport channel descriptors for `deploy/route-control-plane-envelope`."
  [relay-url]
  (cond-> [{:id :validator-udp :available? true :send-ok? false}]
    (non-blank-str? relay-url)
    (conj {:id :https-relay :available? true :send-ok? false})))

(defn build-send-failure-response
  "Builds the canonical error response map when a `send` or non-`send` command fails delivery.
   `kind` is `:send-failed` or `:dial-failed`."
  [verb res err kind]
  (if (= verb "send")
    (if (= kind :send-failed)
      (assoc (or (:response res) {"ok" false})
             "ok" false
             "queued" true
             "mesh_submitted" false
             "transport_error" err
             "error" err)
      (assoc (or (:response res) {"ok" true})
             "ok" true
             "queued" true
             "transport_error" err))
    {"ok" false "error" err}))

(defn finalize-route-net-outcome
  "Builds the canonical `route-net-envelope!` outcome map."
  [mesh-ok? p2p-direct? p2p-peers-targeted error]
  {:mesh-submitted? (boolean mesh-ok?)
   :p2p-direct? (boolean p2p-direct?)
   :mesh-peers-targeted (if mesh-ok? 1 0)
   :p2p-peers-targeted (long (or p2p-peers-targeted 0))
   :error error})

(defn build-p2p-remote-sdp
  "Builds the remote SDP connection map for a P2P DataChannel dial attempt."
  [cand dial-info normalize-fingerprint-fn proxy-url]
  (cond-> {:ip (:host cand)
           :port (int (or (:port cand) 443))
           :remote-ice-ufrag (or (:remote-ice-ufrag dial-info) "ufrag")
           :remote-ice-pwd (or (:remote-ice-pwd dial-info) "pwd")}
    (:remote-fingerprint dial-info)
    (assoc :fingerprint (normalize-fingerprint-fn (:remote-fingerprint dial-info)))
    (:proxy-connect? cand)
    (assoc :proxy proxy-url)))

;; =============================================================================
;; 6. Serve-Mode Startup & Maintenance Pure Builders (`run-serve!`)
;; =============================================================================

(defn build-duplicate-serve-error-event
  "Builds the canonical `duplicate-serve-rejected` JSONL error event map."
  [lock-res lock-file-path]
  (let [canon-wire (errors/canonical-error->wire
                    (or (:canonical-error lock-res)
                        (errors/canonical-error :duplicate-instance
                                                {:locked-pid (:locked-pid lock-res)
                                                 :attempted-pid (:attempted-pid lock-res)
                                                 :lock-file lock-file-path})))]
    (merge canon-wire
           {"event" "duplicate-serve-rejected"
            "ok" false
            "error" "duplicate-instance"
            "legacy_error" "already-running"
            "locked_pid" (:locked-pid lock-res)
            "diagnose" "duplicate-serve-instance-rejected"})))

(defn build-serve-ready-event
  "Builds the canonical `ready` or `connection-failed` event emitted at `run-serve!` startup."
  [conn-res opts]
  (if (:ok? conn-res)
    {"event" "ready"
     "connected" true
     "transport" (name (or (:transport conn-res)
                           (when (and (string? (:relay-url opts)) (not (str/blank? (:relay-url opts))))
                             :http-relay)
                           (:transport opts)
                           :udp))}
    {"event" "connection-failed"
     "connected" false
     "error" (:error conn-res)}))

(defn plan-auto-reoffer-commands
  "Pure F-6 planner: returns vector of `{:session-id sid :cmd {...}}` maps for
   sessions eligible for autonomous P2P re-offer at `now-ms`."
  [state now-ms autonomous?]
  (vec
   (for [[sid sess] (:sessions state)
         :when (hub-dispatch/should-auto-reoffer? state sid now-ms autonomous?)]
     (let [pref-cands (or (get-in sess [:p2p-meta :local-candidates])
                          (get-in sess [:p2p-meta :preferred-candidates])
                          (get-in sess [:p2p :local-candidates])
                          (:default-p2p-candidates state))
           pref-tr (or (get-in sess [:p2p-meta :preferred-transport]) "udp")]
       {:session-id sid
        :cmd {"cmd" "p2p-offer" "session_id" sid "candidates" pref-cands "transport" pref-tr}}))))

;; =============================================================================
;; 7. Validator Dial & Chain-State Query Pure Config Builders
;; =============================================================================

(defn build-validator-node-config
  "Builds the `datachannel.api/create-node` config map for dialing a validator."
  [identity node opts ice-creds]
  (let [turn-cfg (or (:turn-config opts) (:turn-config node))]
    (cond-> {:port 0
             :cert-data (:cert-data identity)
             :ice-creds (or ice-creds (:ice-creds identity))
             :setup "active"}
      turn-cfg (assoc :turn-config turn-cfg)
      (some? (:use-turn-relay? opts))
      (assoc :use-turn-relay? (boolean (:use-turn-relay? opts)))
      (and (nil? (:use-turn-relay? opts)) (some? (:use-turn-relay? turn-cfg)))
      (assoc :use-turn-relay? (boolean (:use-turn-relay? turn-cfg)))
      (and (nil? (:use-turn-relay? opts)) (nil? (:use-turn-relay? turn-cfg)) (true? (:force-relay? turn-cfg)))
      (assoc :use-turn-relay? true))))

(defn build-validator-remote-sdp
  "Builds the remote SDP map for dialing a validator over UDP, TCP, or HTTP CONNECT."
  [node opts normalize-fingerprint-fn resolve-proxy-fn]
  (let [transport (or (:transport opts) :datachannel)
        target-host (if (= transport :connect)
                      (or (kget node :ingress-host :ip) "127.0.0.1")
                      (or (:ip node) "127.0.0.1"))
        target-port (case transport
                      :connect (int (or (kget node :ingress-port :agent-tcp-port :agent-port) 443))
                      :tcp (int (or (kget node :agent-tcp-port :agent-port :port) 5010))
                      (int (or (kget node :agent-port :port) 5010)))]
    (cond-> {:ip target-host
             :port target-port
             :fingerprint (normalize-fingerprint-fn (:fingerprint node))
             :remote-ice-ufrag (or (:ice-ufrag node) "ufrag")
             :remote-ice-pwd (or (:ice-pwd node) "pwd")}
      (= transport :connect)
      (assoc :proxy (or (:proxy opts) (resolve-proxy-fn))))))

;; =============================================================================
;; 7. BIP-039 Wave A: Pure Single-Root Node Runtime Reducer (Rules 2, 4, 5)
;; =============================================================================

(defn init-node-runtime
  "Initializes the single authoritative generation-tagged runtime root map for a
   light-node shell (BIP-039 Wave A, Rule 4)."
  ([] (init-node-runtime {}))
  ([opts]
   {:core (or (:core opts) {})
    :conn (merge {:phase :idle
                  :generation 0
                  :transport nil
                  :target nil
                  :last-error nil}
                 (:conn opts))
    :sync (or (:sync opts) {})
    :updater (or (:updater opts) {})
    :p2p (merge {:peers {} :ingress {} :mdns nil}
                (:p2p opts))
    :rpc (merge {:pending {}}
                (:rpc opts))
    :mealy-rpc (or (:mealy-rpc opts) {})
    :writer (or (:writer opts) {})
    :telemetry (merge {:ab-baseline nil
                       :post-gc-anchor {:last-post-gc-ab nil :last-post-gc-attr nil :last-gc-ms 0}
                       :attr-gap-hysteresis-high? false
                       :events-out-errors 0}
                      (:telemetry opts))
    :control (merge {:queue []
                     :processing? false
                     :shutting-down? false}
                    (:control opts))
    :diagnostics {:ignored-stale 0
                  :rpc-unknown-or-settled 0
                  :rpc-duplicate-register 0
                  :unexpected-runtime-phase 0}}))

(defn reduce-runtime-event
  "Pure generation-tagged state reducer `(reduce-runtime-event rt event) -> [new-rt effects]`
   for the unified light-node single-root runtime (BIP-039 Wave A, Rules 2, 4, 5).
   Wave A wires `:control-enqueue`, `:control-complete`, and `:shutdown` in `node_main.cljs`;
   `:conn-*`, `:rpc-*`, and `:p2p-*`/`:ingress-*` transitions are shape-preserving and ready
   for Wave C (`bitecho.transport.rpc`) wiring.
   Stale-generation callbacks (`gen < current`), invalid phase transitions, and unknown or
   duplicate RPC registrations/settlements never corrupt authority state and always emit
   counted `:diagnose` effects."
  [rt event]
  (let [etype (:type event)
        cur-gen (long (get-in rt [:conn :generation] 0))]
    (case etype
      :conn-start
      (let [next-gen (inc cur-gen)
            tr (:transport event)
            target (:target event)
            rt' (update rt :conn merge {:phase :connecting
                                        :generation next-gen
                                        :transport tr
                                        :target target
                                        :last-error nil})]
        [rt' [{:effect :dial-transport :generation next-gen :transport tr :target target}]])

      :conn-open
      (let [ev-gen (long (or (:generation event) 0))
            cur-phase (get-in rt [:conn :phase])]
        (cond
          (< ev-gen cur-gen)
          (let [diag {:effect :diagnose :reason :stale-runtime-generation
                      :event-type :conn-open :event-gen ev-gen :current-gen cur-gen}]
            [(update-in rt [:diagnostics :ignored-stale] inc0) [diag]])

          (> ev-gen cur-gen)
          (let [diag {:effect :diagnose :reason :unexpected-runtime-generation
                      :event-type :conn-open :event-gen ev-gen :current-gen cur-gen}]
            [rt [diag]])

          (not= :connecting cur-phase)
          (let [diag {:effect :diagnose :reason :unexpected-runtime-phase
                      :event-type :conn-open :phase cur-phase :generation cur-gen}]
            [(update-in rt [:diagnostics :unexpected-runtime-phase] inc0) [diag]])

          :else
          [(assoc-in rt [:conn :phase] :open) []]))

      :conn-close
      (let [ev-gen (long (or (:generation event) 0))
            reason (or (:reason event) :closed)]
        (if (< ev-gen cur-gen)
          (let [diag {:effect :diagnose :reason :stale-runtime-generation
                      :event-type :conn-close :event-gen ev-gen :current-gen cur-gen :close-reason reason}]
            [(update-in rt [:diagnostics :ignored-stale] inc0) [diag]])
          (if (> ev-gen cur-gen)
            (let [diag {:effect :diagnose :reason :unexpected-runtime-generation
                        :event-type :conn-close :event-gen ev-gen :current-gen cur-gen :close-reason reason}]
              [rt [diag]])
            [(-> rt
                 (assoc-in [:conn :phase] :closed)
                 (assoc-in [:conn :last-error] reason))
             [{:effect :close-node :generation cur-gen :reason reason}]])))

      :rpc-register
      (let [req-id (str (:req-id event))
            op (:op event)]
        (if (contains? (get-in rt [:rpc :pending]) req-id)
          (let [diag {:effect :diagnose :reason :rpc-duplicate-register
                      :req-id req-id :op op}]
            [(update-in rt [:diagnostics :rpc-duplicate-register] inc0) [diag]])
          [(assoc-in rt [:rpc :pending req-id] {:op op :registered? true}) []]))

      (:rpc-complete :rpc-timeout)
      (let [req-id (str (:req-id event))]
        (if-not (contains? (get-in rt [:rpc :pending]) req-id)
          (let [diag {:effect :diagnose :reason :rpc-unknown-or-settled
                      :event-type etype :req-id req-id}]
            [(update-in rt [:diagnostics :rpc-unknown-or-settled] inc0) [diag]])
          [(update-in rt [:rpc :pending] dissoc req-id)
           (if (= etype :rpc-timeout)
             [{:effect :diagnose :reason :rpc-timeout :req-id req-id}]
             [])]))

      :p2p-peer-put
      [(assoc-in rt [:p2p :peers (:session-id event)] (:peer event)) []]

      :p2p-peer-remove
      [(update-in rt [:p2p :peers] dissoc (:session-id event)) []]

      :ingress-peer-put
      [(assoc-in rt [:p2p :ingress (:peer-id event)] (:peer event)) []]

      :ingress-peer-remove
      [(update-in rt [:p2p :ingress] dissoc (:peer-id event)) []]

      :control-enqueue
      (let [q (conj (vec (get-in rt [:control :queue] [])) (:line event))
            busy? (boolean (get-in rt [:control :processing?]))]
        (if busy?
          [(assoc-in rt [:control :queue] q) []]
          [(-> rt
               (assoc-in [:control :queue] (vec (rest q)))
               (assoc-in [:control :processing?] true))
           [{:effect :process-control-line :line (first q)}]]))

      :control-complete
      (let [q (vec (get-in rt [:control :queue] []))]
        (if (empty? q)
          [(assoc-in rt [:control :processing?] false) []]
          [(-> rt
               (assoc-in [:control :queue] (vec (rest q)))
               (assoc-in [:control :processing?] true))
           [{:effect :process-control-line :line (first q)}]]))

      :shutdown
      (if (true? (get-in rt [:control :shutting-down?]))
        [rt []]
        [(assoc-in rt [:control :shutting-down?] true)
         [{:effect :shutdown-cleanup :generation cur-gen}]])

      ;; Unrecognized event -> counted :diagnose (Rule 5)
      [rt [{:effect :diagnose :reason :unknown-runtime-event :event-type etype}]])))

(defn runtime-atom-summary
  "Pure projection of the single-root runtime state for status/diagnostics reporting."
  [rt]
  {:phase (get-in rt [:conn :phase] :idle)
   :generation (long (get-in rt [:conn :generation] 0))
   :transport (get-in rt [:conn :transport])
   :pending_rpc_count (count (get-in rt [:rpc :pending] {}))
   :p2p_peers_count (count (get-in rt [:p2p :peers] {}))
   :ingress_peers_count (count (get-in rt [:p2p :ingress] {}))
   :control_queue_depth (count (get-in rt [:control :queue] []))
   :shutting_down (boolean (get-in rt [:control :shutting-down?]))
   :ignored_stale (long (get-in rt [:diagnostics :ignored-stale] 0))
   :rpc_unknown_or_settled (long (get-in rt [:diagnostics :rpc-unknown-or-settled] 0))
   :rpc_duplicate_register (long (get-in rt [:diagnostics :rpc-duplicate-register] 0))
   :unexpected_runtime_phase (long (get-in rt [:diagnostics :unexpected-runtime-phase] 0))})

(def derive-cold-boot-mldsa65-signer
  "Pure helper deriving a deterministic ephemeral ML-DSA-65 transport signer for unrotated
   cold-boot unlocked identities (no rotated `echp1` `:principal-id`), matching browser
   `hydrate-browser-live-mldsa65!`. Returns `nil` when locked or rotated without ML-DSA-65 SK."
  kp/derive-cold-boot-mldsa65-signer)

(defn upgrade-outbound-agent-envelope-v2
  "Gate G-A (Wave 49b): Upgrades an internal agent envelope `{:agent-pubkey ... :event ...}`
   to a signed `:v 2` Envelope via `wrap-fn` using `signer` (never falls back to `:v 1`).
   Passes already-signed `:v 2` maps and non-agent maps through unchanged.
   Throws ex-info fail-closed when an internal agent envelope cannot be signed as `:v 2`."
  [env signer wrap-fn opts]
  (if (and (map? env)
           (not= 2 (:v env))
           (string? (:agent-pubkey env))
           (map? (:event env)))
    (let [wres (wrap-fn (:event env) (:agent-pubkey env) nil (:dac env)
                        (cond-> (assoc (or opts {}) :mldsa65-signer signer)
                          (:subnet-id env) (assoc :subnet-id (:subnet-id env))))]
      (if (and (:ok? wres) (map? (:envelope wres)))
        (:envelope wres)
        (throw (ex-info (str "env2-outbound-wrap-failed: " (or (:reason wres) :env2-missing-signer))
                        (or wres {:ok? false :reason :env2-missing-signer})))))
    env))

(defn mldsa-rec->signer
  "Converts a persisted/live ML-DSA-65 record map into a canonical `:mldsa65` signer map."
  [rec]
  {:signer-alg :mldsa65
   :signer-pk (or (:public-key rec) (basalt/hex->bytes (:pk-hex rec)))
   :signer-sk (:private-key rec)
   :principal-id (:principal-id rec)})

(defn encode-outbound-v2-wire
  "Upgrades `env` via `upgrade-outbound-agent-envelope-v2` and encodes to wire bytes via `encode-fn`."
  [env bytes-pred signer wrap-fn encode-fn opts]
  (if (bytes-pred env)
    env
    (encode-fn (upgrade-outbound-agent-envelope-v2 env signer wrap-fn opts))))

;; =============================================================================
;; G-D2: Mode B Remote Datalog Query & Shared VCS Orchestrator
;; =============================================================================

(defn- rt-now-ms []
  #?(:clj (System/currentTimeMillis)
     :cljs (.now js/Date)))

(defn- rt-try-nil [f]
  (try (f) (catch #?(:clj Exception :cljs :default) _ nil)))

(defn identity->pqc-cmd-opts
  "Extracts transient ML-DSA-65 signing credentials from `identity` (including live
   in-memory updates from `:live-mldsa65-atom` after `ctl rotate-principal`) without
   persisting secrets into light-node state."
  [identity]
  (let [live (when-let [la (:live-mldsa65-atom identity)]
               @la)]
    (merge (select-keys identity [:mldsa65-pk-hex :mldsa65-privkey-bytes :principal-id])
           (when (map? live)
             (select-keys live [:mldsa65-pk-hex :mldsa65-privkey-bytes :principal-id])))))

(defn remote-mode-b-datalog-query?
  "Returns true iff the command invokes `datalog-query` (or `query` with `--datalog`/`--query`),
   explicitly requests remote execution (`--sync`), and is NOT `--local-only`."
  [eff-domain-verb cmd-map]
  (let [v (str (or eff-domain-verb ""))
        m (if (map? cmd-map) cmd-map {})
        sync? (boolean (or (true? (get m "sync"))
                           (true? (:sync m))
                           (true? (:sync? m))))
        local-only? (boolean (or (true? (get m "local_only"))
                                 (true? (get m "local-only"))
                                 (true? (:local-only m))))
        datalog? (or (= "datalog-query" v)
                     (and (= "query" v)
                          (or (some? (get m "datalog"))
                              (some? (:datalog m))
                              (some? (get m "query"))
                              (some? (:query m)))))]
    (boolean (and datalog? sync? (not local-only?)))))

(defn execute-remote-mode-b-datalog-query!
  "Shared cross-platform Mode B remote `:datalog-query` Storage-RPC pre-execution &
   fail-closed client verification via `apply-mode-b-query-result`."
  [state-atom cmd-map identity default-relay-url opts io on-done]
  (let [raw-q (kget cmd-map "datalog" "query" :datalog :query)
        parsed (cap-dl/parse-datalog-rpc-query raw-q)
        pqc-opts (identity->pqc-cmd-opts identity)
        fail-mode-b! (fn [diag-k err-str & [extra-resp extra-diag]]
                       (let [st' (swap! state-atom update-in [:diagnostics diag-k] inc0)]
                         (on-done {:state st'
                                   :response (merge {"ok" false "mode" "mode-b" "error" err-str} extra-resp)
                                   :effects [(merge {:effect :diagnose :type :diagnose :reason diag-k} extra-diag)]
                                   :net-envelopes []
                                   :stdout-events []})))]
    (if-not (:ok? parsed)
      (on-done (hub-dispatch/handle-command @state-atom cmd-map (:privkey-bytes identity) pqc-opts))
      (let [parsed-q (:q parsed)
            sub-raw (kget cmd-map "subnet_id" "subnet-id" :subnet-id)
            sub-clean (when (non-blank-str? sub-raw) (str/trim sub-raw))
            eff-q (if (and (map? parsed-q) (nil? (:subnet-id parsed-q)) sub-clean)
                    (assoc parsed-q :subnet-id sub-clean)
                    parsed-q)
            req-sub (or sub-clean (when (map? eff-q) (:subnet-id eff-q)) (:subnet-id @state-atom))
            explicit-cmd-relay (kget cmd-map "relay_url" "relay-url" :relay-url)
            pool-relay (first (remove str/blank? (kget cmd-map "relay_urls" :relay-urls)))
            raw-relay (or (when (non-blank-str? explicit-cmd-relay) explicit-cmd-relay)
                          default-relay-url pool-relay
                          (first (extract-cmd-relay-urls cmd-map default-relay-url)))
            eff-relay (when (non-blank-str? raw-relay)
                        (or (relay/normalize-relay-base-url raw-relay)
                            (str/replace (str/trim raw-relay) #"/+$" "")))
            explicit-relay? (boolean (non-blank-str? explicit-cmd-relay))
            cmd-relay-only? (boolean (or (kget cmd-map "relay_only" "relay-only" :relay-only?) (:relay-only? opts)))
            has-wire-rpc? (fn? (:send-wire-rpc! io))
            has-http-rpc? (fn? (:send-http-rpc! io))
            wire-avail? (boolean (and has-wire-rpc? (not cmd-relay-only?) (not explicit-relay?)))
            relay-only? (boolean (or cmd-relay-only? explicit-relay? (not has-wire-rpc?)))]
        (cond
          (and (not has-wire-rpc?) (not has-http-rpc?))
          (fail-mode-b! :no-transport-available "no-transport-available")

          (and (not wire-avail?) (str/blank? (str (or eff-relay ""))))
          (fail-mode-b! :missing-relay-url "missing-relay-url")

          :else
          (let [st0 @state-atom
                pk-hex (or (kget identity :pubkey-hex :pubkey) (kget st0 :pubkey-hex :pubkey))
                sk (or (:privkey-bytes identity) (:privkey-bytes st0))
                voucher (kget cmd-map "voucher" :voucher)
                dac-id (kget cmd-map "spend_dac_id" :spend-dac-id)
                tms (or (kget cmd-map "timeout_ms" :timeout-ms) (:timeout-ms opts))
                snap-keys (or (:env2-snapshot-keys io) (:env2-snapshot-keys opts))
                req-map (cond-> {:query eff-q :datalog eff-q}
                          req-sub (assoc :subnet req-sub)
                          (map? voucher) (assoc :voucher voucher)
                          (non-blank-str? dac-id) (assoc :spend-dac-id dac-id))
                rpc-opts (cond-> {:pubkey-hex pk-hex :privkey-bytes sk :identity identity
                                  :relay-only? relay-only? :wire-available? wire-avail?
                                  :state-snapshot (if (seq snap-keys) (select-keys st0 snap-keys) st0)}
                           eff-relay (assoc :relay-url eff-relay)
                           tms (assoc :timeout-ms tms)
                           (:transport opts) (assoc :transport (:transport opts)))]
            ((:storage-rpc-datalog-query! io)
             state-atom req-map rpc-opts (select-keys io [:send-http-rpc! :send-wire-rpc!])
             (fn [rpc-res]
               (if-not (:ok? rpc-res)
                 (let [err-val (or (kget rpc-res :rpc-error :error) :datalog-query-failed)]
                   (fail-mode-b! :datalog-query-rpc-failed
                                 (if (keyword? err-val) (name err-val) (str err-val))
                                 (cond-> {}
                                   (:status rpc-res) (assoc "status" (:status rpc-res))
                                   eff-relay (assoc "relay_url" eff-relay))
                                 {:rpc-error err-val}))
                 (let [st @state-atom
                       opt-anchors (:trusted-root-anchors opts)
                       st-anchors (:trusted-root-anchors st)
                       eff-anchors (or opt-anchors st-anchors state-root/bundled-trusted-root-manifest)
                       eff-dig (or (:expected-trust-root-digest opts)
                                   (:expected-trust-root-digest st)
                                   (when (and (nil? opt-anchors) (nil? st-anchors))
                                     state-root/bundled-trusted-root-digest)
                                   (:manifest/sha256 eff-anchors))
                       eff-qc (or (:chain-state-qc opts) (kget st :chain-state-qc :last-verified-chain-state-qc))
                       eff-gen (long (or (:release-generation opts)
                                         (get-in st [:mode-b-floors :release-generation])
                                         (:release-generation eff-anchors)
                                         1))
                       v-opts (cond-> {:local-clock-ms (long (or (:local-clock-ms opts) (rt-now-ms)))
                                       :release-generation eff-gen}
                                (map? eff-anchors) (assoc :trusted-root-anchors eff-anchors)
                                (non-blank-str? eff-dig) (assoc :expected-trust-root-digest eff-dig)
                                (map? eff-qc) (assoc :chain-state-qc eff-qc))
                       mode-b-cmd (assoc cmd-map "cmd" "datalog-query" "datalog" eff-q
                                         "mode_b_response" (:data rpc-res) "mode_b_verify_opts" v-opts)]
                   (on-done (hub-dispatch/handle-command st mode-b-cmd (:privkey-bytes identity) pqc-opts))))))))))))

(defn execute-vcs-async!
  "BIP-052 Phase A (Shared .cljc Shell Orchestrator): Executes `vcs` (`fetch`, `import`,
   `apply`, `checkout`, `export-git`) with recursive missing-blob remote fetch (`SHA-256 == CID`),
   canonical Fressian `:vcs/tree` encoding, atomic blob-before-tree upload over Storage RPC / HTTP,
   optional monotonic signed `--path` pointer publishing, thin `state.fressian` disk cache
   persistence, and fail-closed counted Rule 5 diagnostics."
  [cmd-map state-atom identity state-file relay-url vcs-io on-done]
  (let [tokens (hub-ops/vcs-cmd-tokens cmd-map)
        parsed (vcs-checkout/parse-vcs-ctl-command tokens)
        finish-fail! (fn [err-k detail & [op-name extra-resp]]
                       (let [res (hub-ops/vcs-fail-response @state-atom err-k detail op-name)]
                         (reset! state-atom (:state res))
                         (on-done (cond-> (dissoc res :ok?)
                                    (seq extra-resp) (update :response merge extra-resp)))))
        prune-if-disk (fn [st]
                        (if state-file
                          (cache/prune-inline-hot-blobs st 0)
                          st))]
    (if-not (:ok? parsed)
      (finish-fail! (or (:error parsed) :vcs-invalid-ctl-command) (:detail parsed))
      (let [op (:op parsed)
            op-name (case op
                      :vcs/fetch "fetch"
                      :vcs/import "import"
                      :vcs/apply "apply"
                      :vcs/checkout "checkout"
                      :vcs/export-git "export-git"
                      (name op))
            local-only? (boolean (:local-only? parsed))
            sub-id (str (or (:subnet-id parsed)
                            (get cmd-map "subnet_id")
                            (:subnet-id @state-atom)
                            config/default-network-uri))
            art-relay (extract-cmd-relay-url cmd-map relay-url)
            art-relay-urls (vec (remove str/blank? (concat (extract-cmd-relay-urls cmd-map relay-url)
                                                           (when art-relay [art-relay]))))
            read-local-blob!
            (fn [blobs-map norm-cid]
              (let [hot (or (get blobs-map norm-cid)
                            (hub-ops/vcs-blob-bytes @state-atom norm-cid))]
                (cond
                  (and hot (= norm-cid (vcs-patch/blob-cid hot)))
                  {:ok? true :bytes hot :source :cached}

                  (and state-file (fn? (:read-cache-blob! vcs-io)))
                  (let [dres ((:read-cache-blob! vcs-io) norm-cid)
                        bs (or (:bytes dres) (get-in dres [:blob :blob/bytes]))]
                    (if (and (:ok? dres) bs (= norm-cid (vcs-patch/blob-cid bs)))
                      {:ok? true :bytes bs :source :cached}
                      {:ok? false}))

                  :else {:ok? false})))
            ensure-blob!
            (fn [blobs-map cid allow-remote? max-bytes cb]
              (let [norm-cid (when (string? cid) (str/lower-case (str/trim cid)))]
                (if-not (and norm-cid (= 64 (count norm-cid)))
                  (cb {:ok? false :error-kw :vcs-invalid-cid :detail {:cid cid}})
                  (let [loc (read-local-blob! blobs-map norm-cid)]
                    (if (:ok? loc)
                      (let [bs (:bytes loc)
                            sz (fressian/count-bytes bs)]
                        (if (and max-bytes (> sz (long max-bytes)))
                          (cb {:ok? false
                               :error-kw :vcs-checkout-too-large
                               :detail {:cid norm-cid :bytes sz :max-bytes (long max-bytes)}})
                          (cb {:ok? true
                               :bytes bs
                               :source :cached
                               :blobs (assoc blobs-map norm-cid bs)})))
                      (if-not (and allow-remote?
                                   (not local-only?)
                                   (seq art-relay-urls)
                                   (or (fn? (:fetch-remote-blob-bounded! vcs-io))
                                       (fn? (:fetch-remote-blob! vcs-io))))
                        (cb {:ok? false :error-kw :vcs-missing-blob :detail {:cid norm-cid}})
                        (let [fetch-cb
                              (fn [fres]
                                (let [bs (:bytes fres)]
                                  (cond
                                    (not (:ok? fres))
                                    (cb {:ok? false
                                         :error-kw (or (:error-kw fres) :vcs-missing-blob)
                                         :detail (merge {:cid norm-cid} (:detail fres))})

                                    (not= norm-cid (vcs-patch/blob-cid bs))
                                    (cb {:ok? false
                                         :error-kw :vcs-blob-hash-mismatch
                                         :detail {:cid norm-cid :actual (vcs-patch/blob-cid bs)}})

                                    (and max-bytes (> (fressian/count-bytes bs) (long max-bytes)))
                                    (cb {:ok? false
                                         :error-kw :vcs-checkout-too-large
                                         :detail {:cid norm-cid
                                                  :bytes (fressian/count-bytes bs)
                                                  :max-bytes (long max-bytes)}})

                                    :else
                                    (do
                                      (when (and state-file (fn? (:write-cache-blob! vcs-io)))
                                        (rt-try-nil #((:write-cache-blob! vcs-io) norm-cid bs)))
                                      (cb {:ok? true
                                           :bytes bs
                                           :source :fetched
                                           :blobs (assoc blobs-map norm-cid bs)})))))]
                          (if (fn? (:fetch-remote-blob-bounded! vcs-io))
                            ((:fetch-remote-blob-bounded! vcs-io) art-relay-urls norm-cid sub-id max-bytes fetch-cb)
                            ((:fetch-remote-blob! vcs-io) art-relay-urls norm-cid sub-id fetch-cb)))))))))
            ensure-cids!
            (fn [init-blobs cid-items allow-remote? max-total-bytes init-bytes cb]
              (let [cap (long (or max-total-bytes vcs-checkout/default-max-checkout-bytes))
                    start-bytes (long (or init-bytes 0))
                    norm-items (->> cid-items
                                    (map (fn [item]
                                           (if (map? item)
                                             {:cid (:cid item) :mult (long (max 1 (or (:mult item) 1)))}
                                             {:cid item :mult 1})))
                                    (reduce (fn [{:keys [seen items]} {:keys [cid mult]}]
                                              (let [nc (when (string? cid) (str/lower-case (str/trim cid)))]
                                                (if (and nc (contains? seen nc))
                                                  {:seen seen :items items}
                                                  {:seen (cond-> seen nc (conj nc))
                                                   :items (conj items {:cid cid :mult mult})})))
                                            {:seen #{} :items []})
                                    :items)]
                (letfn [(step [rem blobs-map fetched-n cached-n acc-bytes]
                          (if (empty? rem)
                            (cb {:ok? true
                                 :blobs blobs-map
                                 :fetched-blobs fetched-n
                                 :cached-blobs cached-n
                                 :total-bytes acc-bytes})
                            (let [{:keys [cid mult]} (first rem)
                                  rem-budget (max 0 (- cap acc-bytes))
                                  per-blob-max (long (quot rem-budget mult))]
                              (ensure-blob!
                               blobs-map cid allow-remote? per-blob-max
                               (fn [r]
                                 (if-not (:ok? r)
                                   (cb (assoc r :failed-cid cid))
                                   (let [bsz (fressian/count-bytes (:bytes r))
                                         next-bytes (+ acc-bytes (* mult bsz))]
                                     (if (> next-bytes cap)
                                       (cb {:ok? false
                                            :error-kw :vcs-checkout-too-large
                                            :failed-cid cid
                                            :detail {:bytes next-bytes :max-checkout-bytes cap}})
                                       (step (rest rem)
                                             (:blobs r)
                                             (if (= :fetched (:source r)) (inc fetched-n) fetched-n)
                                             (if (= :cached (:source r)) (inc cached-n) cached-n)
                                             next-bytes)))))))))]
                  (step norm-items init-blobs 0 0 start-bytes))))
            persist-blobs-to-disk!
            (fn [blobs]
              (when (and state-file (fn? (:write-cache-blob! vcs-io)))
                (doseq [b blobs]
                  (when (and (:blob/cid b) (:blob/bytes b))
                    (rt-try-nil #((:write-cache-blob! vcs-io) (:blob/cid b) (:blob/bytes b)))))))
            run-write-flow!
            (fn [write-spec]
              (let [st0 @state-atom
                    ptr-path (:path parsed)
                    proceed-prep!
                    (fn [min-remote-seq]
                      (let [prep (hub-dispatch/prepare-vcs-write
                                  st0
                                  (assoc write-spec
                                         :parsed parsed
                                         :min-remote-seq min-remote-seq)
                                  (:privkey-bytes identity)
                                  sub-id)]
                        (if-not (:ok? prep)
                          (do
                            (reset! state-atom (:state prep))
                            (on-done (dissoc prep :ok?)))
                          (let [wi (:write-intent prep)
                                ordered (:upload-blobs wi)
                                finish-commit!
                                (fn [outcome]
                                  (let [committed (hub-ops/commit-vcs-write-outcome @state-atom wi outcome)]
                                    (if-not (:ok? committed)
                                      (do
                                        (reset! state-atom (:state committed))
                                        (on-done (dissoc committed :ok?)))
                                      (do
                                        (persist-blobs-to-disk! ordered)
                                        (let [st-final (prune-if-disk (:state committed))]
                                          (reset! state-atom st-final)
                                          (on-done (assoc (dissoc committed :ok?)
                                                          :state st-final)))))))]
                            (if local-only?
                              (finish-commit! {:ok? true :local-only? true :uploaded-count 0})
                              (if (str/blank? (str art-relay))
                                (finish-commit! {:ok? false
                                                 :error-kw :vcs-no-relay-configured
                                                 :error "no-relay-configured"})
                                (if-not (fn? (:put-remote-artifact! vcs-io))
                                  (finish-commit! {:ok? false
                                                   :error-kw :vcs-shell-io-required
                                                   :error "vcs-put-unsupported"})
                                  (let [ptr (:pointer wi)
                                        eff-sub (:subnet wi)
                                        tot (count ordered)]
                                    (letfn [(upload-step [idx rem]
                                              (if (empty? rem)
                                                (finish-commit! {:ok? true :uploaded-count tot})
                                                (let [blob (first rem)
                                                      last? (empty? (rest rem))
                                                      step-ptr (when last? ptr)]
                                                  ((:put-remote-artifact! vcs-io)
                                                   art-relay blob step-ptr eff-sub identity @state-atom
                                                   (fn [up-res]
                                                     (if (:ok? up-res)
                                                       (upload-step (inc idx) (rest rem))
                                                       (finish-commit!
                                                        {:ok? false
                                                         :error-kw (if step-ptr :vcs-pointer-upload-failed :vcs-upload-failed)
                                                         :error (or (:error up-res) "vcs-upload-failed")
                                                         :status (:status up-res)
                                                         :detail (merge {:cid (:blob/cid blob) :index idx}
                                                                        (when (map? (:detail up-res)) (:detail up-res)))
                                                         :stage (if step-ptr :tree-or-pointer :file-blob)})))))))]
                                      (upload-step 0 ordered))))))))))]
                (if (and ptr-path (nil? (:seq parsed)) (not local-only?))
                  (cond
                    (str/blank? (str art-relay))
                    (finish-fail! :vcs-no-relay-configured {:op op-name :path ptr-path} op-name)

                    (not (fn? (:fetch-remote-pointer-seq! vcs-io)))
                    (finish-fail! :vcs-pointer-seq-lookup-failed
                                  {:op op-name :path ptr-path :reason "pointer-seq-lookup-unsupported"}
                                  op-name)

                    :else
                    ((:fetch-remote-pointer-seq! vcs-io)
                     art-relay sub-id ptr-path
                     (fn [rseq]
                       (let [lookup-res (cond
                                          (and (integer? rseq) (>= (long rseq) 0))
                                          {:ok? true :seq (long rseq)}

                                          (and (map? rseq) (true? (:ok? rseq)) (integer? (:seq rseq)) (>= (long (:seq rseq)) 0))
                                          {:ok? true :seq (long (:seq rseq))}

                                          (map? rseq) rseq
                                          :else {:ok? false :error-kw :vcs-pointer-seq-lookup-failed})]
                         (if (:ok? lookup-res)
                           (proceed-prep! (:seq lookup-res))
                           (finish-fail! (or (:error-kw lookup-res) :vcs-pointer-seq-lookup-failed)
                                         (merge {:op op-name :path ptr-path}
                                                (when (:status lookup-res) {:status (:status lookup-res)})
                                                (when (map? (:detail lookup-res)) (:detail lookup-res)))
                                         op-name))))))
                  (proceed-prep! (get cmd-map "min_remote_seq")))))
            fetch-and-decode-tree!
            (fn [cid cid-key decode-opts op-lbl on-tree]
              (let [eff-cap (long (or (:max-checkout-bytes parsed) vcs-checkout/default-max-checkout-bytes))
                    tree-cap (long (min vcs-patch/default-max-file-bytes eff-cap))]
                (ensure-blob!
                 {} cid true tree-cap
                 (fn [t-res]
                   (if-not (:ok? t-res)
                     (finish-fail! (if (contains? #{:vcs-blob-hash-mismatch :vcs-checkout-too-large} (:error-kw t-res))
                                     (:error-kw t-res)
                                     :vcs-missing-tree-blob)
                                   (merge {cid-key cid} (:detail t-res))
                                   op-lbl)
                     (let [tree-res (if decode-opts
                                      (vcs-checkout/decode-and-validate-vcs-tree (:bytes t-res) decode-opts)
                                      (vcs-checkout/decode-and-validate-vcs-tree (:bytes t-res)))]
                       (if-not (:ok? tree-res)
                         (finish-fail! (or (:error tree-res) :vcs-invalid-tree-blob)
                                       (merge {cid-key cid} (:detail tree-res))
                                       op-lbl)
                         (on-tree {:tree (:tree tree-res)
                                   :tree-bytes (fressian/count-bytes (:bytes t-res))
                                   :blobs (:blobs t-res)
                                   :source (:source t-res)
                                   :eff-cap eff-cap}))))))))]
        (case op
          (:vcs/fetch :vcs/checkout :vcs/export-git)
          (let [tcid (:tree-cid parsed)]
            (fetch-and-decode-tree!
             tcid :tree-cid {:max-checkout-bytes (:max-checkout-bytes parsed)} op-name
             (fn [{:keys [tree tree-bytes blobs source eff-cap]}]
               (let [cid-mults (frequencies (map (comp :cid val) (sort-by key (:entries tree))))
                     entry-items (mapv (fn [c] {:cid c :mult (get cid-mults c 1)})
                                       (distinct (map (comp :cid val) (sort-by key (:entries tree)))))]
                 (ensure-cids!
                  blobs entry-items true eff-cap tree-bytes
                  (fn [e-res]
                    (if-not (:ok? e-res)
                      (finish-fail! (or (:error-kw e-res) :vcs-missing-blob)
                                    (merge {:tree-cid tcid} (:detail e-res))
                                    op-name)
                      (let [st0 @state-atom
                            hyd-st (reduce-kv cache/inject-hydrated-blob st0 (:blobs e-res))
                            cmd-res (hub-dispatch/handle-command
                                     hyd-st cmd-map (:privkey-bytes identity)
                                     (identity->pqc-cmd-opts identity))
                            resp0 (:response cmd-res)
                            resp1 (if (= op :vcs/fetch)
                                    (assoc resp0
                                           "fetched_blobs" (+ (if (= :fetched source) 1 0) (long (:fetched-blobs e-res)))
                                           "cached_blobs" (+ (if (= :cached source) 1 0) (long (:cached-blobs e-res)))
                                           "unique_blobs" (+ 1 (count entry-items)))
                                    resp0)
                            next-diags (get-in cmd-res [:state :diagnostics])
                            clean-st (prune-if-disk (cond-> st0 next-diags (assoc :diagnostics next-diags)))]
                        (reset! state-atom clean-st)
                        (on-done (assoc cmd-res :state clean-st :response resp1))))))))))

          :vcs/import
          (if-not (fn? (:walk-import-dir! vcs-io))
            (finish-fail! :vcs-shell-io-required {:op "import"} "import")
            (let [walk-res ((:walk-import-dir! vcs-io)
                            (:in-dir parsed)
                            {:max-checkout-bytes (:max-checkout-bytes parsed)
                             :max-file-bytes vcs-patch/default-max-file-bytes
                             :max-tree-entries vcs-patch/default-max-tree-entries})]
              (if-not (:ok? walk-res)
                (finish-fail! (or (:error walk-res) :vcs-invalid-source-dir) (:detail walk-res) "import")
                (let [built (vcs-checkout/build-vcs-tree-from-files
                             (:entries walk-res)
                             {:max-checkout-bytes (:max-checkout-bytes parsed)})]
                  (if-not (:ok? built)
                    (finish-fail! (or (:error built) :vcs-import-failed) (:detail built) "import")
                    (run-write-flow!
                     (assoc (select-keys built [:tree :tree-cid :tree-blob :file-blobs :files-count :total-bytes])
                            :op :vcs/import)))))))

          :vcs/apply
          (let [btcid (:base-tree-cid parsed)
                patch-res (cond
                            (some? (:patch parsed))
                            {:ok? true :diff (:patch parsed)}

                            (and (:patch-file parsed) (fn? (:read-patch-file! vcs-io)))
                            ((:read-patch-file! vcs-io) (:patch-file parsed) vcs-patch/default-max-patch-bytes)

                            :else
                            {:ok? false :error :vcs-shell-io-required :detail {:op "apply"}})]
            (if-not (:ok? patch-res)
              (finish-fail! (or (:error patch-res) :vcs-patch-read-failed) (:detail patch-res) "apply")
              (let [diff-str (:diff patch-res)]
                (fetch-and-decode-tree!
                 btcid :base-tree-cid nil "apply"
                 (fn [{base-tree :tree :keys [tree-bytes blobs eff-cap]}]
                   (let [plan (vcs-patch/collect-patch-target-paths base-tree diff-str)]
                     (if-not (:ok? plan)
                       (finish-fail! (or (:error plan) :vcs-invalid-diff) (:detail plan) "apply")
                       (ensure-cids!
                        blobs (:required-cids plan) true eff-cap tree-bytes
                        (fn [b-res]
                          (if-not (:ok? b-res)
                            (finish-fail! (or (:error-kw b-res) :vcs-missing-base-blob)
                                          (merge {:base-tree-cid btcid} (:detail b-res))
                                          "apply")
                            (let [blobs-map (:blobs b-res)
                                  applied (vcs-patch/apply-patch
                                           base-tree
                                           #(get blobs-map %)
                                           {:format :unified-diff
                                            :diff diff-str
                                            :expected-result-tree-cid (:expected-result-tree-cid parsed)})]
                              (if-not (:ok? applied)
                                (finish-fail! (or (:error applied) :vcs-patch-failed) (:detail applied) "apply")
                                (let [enc (vcs-patch/encode-tree-blob (:tree applied))]
                                  (if-not (:ok? enc)
                                    (finish-fail! (or (:error enc) :vcs-invalid-tree-schema) (:detail enc) "apply")
                                    (run-write-flow!
                                     {:op :vcs/apply
                                      :tree (:tree enc)
                                      :tree-cid (:tree-cid enc)
                                      :tree-blob (:blob enc)
                                      :file-blobs (:blobs applied)
                                      :base-tree-cid btcid
                                      :files-count (count (get-in enc [:tree :entries]))
                                      :total-bytes (reduce + 0 (map fressian/count-bytes (vals (:blobs applied))))})))))))))))))))

          (finish-fail! :vcs-unknown-subcommand {:op op}))))))

;; =============================================================================
;; 9. Gate G-D3: Stage-C Backup & Startup Diagnostics Pure Helpers
;; =============================================================================

(defn extract-stage-c-backup-opts
  "Extracts normalized Stage-C backup/restore options from `cmd-map` and `opts`."
  [cmd-map opts default-relay default-slot]
  {:relay-url (or (kget cmd-map "relay_url" "relay-url" :relay-url)
                  default-relay
                  (:relay-url opts))
   :subnet-id (str (or (kget cmd-map "subnet_id" "subnet-id" :subnet-id)
                       (:subnet-id opts)
                       "bitecho.org/infra"))
   :slot (or (kget cmd-map "slot" :slot) (:slot opts) default-slot)
   :voucher (kget cmd-map "voucher" :voucher)
   :spend-dac-id (kget cmd-map "spend_dac_id" :spend-dac-id)
   :min-expected-seq (kget cmd-map "min_expected_seq" :min-expected-seq)
   :observed-hwm (kget cmd-map "observed_hwm" :observed-hwm)})

(defn format-backup-put-response
  "Formats `backup-put` wire response across JVM and Node.js light-node shells."
  [res {:keys [cmd-key? relay-url subnet-id canonical-error->wire-fn]}]
  (if (:ok? res)
    (cond-> {"ok" true
             "seq" (:seq res)
             "cid" (:cid res)
             "path" (:path res)}
      cmd-key? (assoc "cmd" "backup-put")
      relay-url (assoc "relay_url" relay-url)
      subnet-id (assoc "subnet_id" subnet-id)
      (:transport res) (assoc "transport" (name (:transport res))))
    (if canonical-error->wire-fn
      (cond-> (canonical-error->wire-fn (:canonical-error res))
        (:rpc-error res) (assoc "rpc_error" (name (:rpc-error res))))
      (cond-> {"ok" false
               "error" (name (or (:error res) :storage-publish-failed))
               "stage" (when (:stage res) (name (:stage res)))
               "status" (or (:status res) 0)}
        cmd-key? (assoc "cmd" "backup-put")
        (:rpc-error res) (assoc "rpc_error" (name (:rpc-error res)))))))

(defn format-backup-restore-fetch-error
  "Formats `backup-restore` fetch failure wire response across JVM and Node.js shells."
  [fetched backup-path {:keys [cmd-key?]}]
  (if cmd-key?
    {"ok" false
     "cmd" "backup-restore"
     "error" (name (or (:error fetched) :backup-fetch-failed))
     "path" backup-path}
    (case (:error fetched)
      :backup-not-found {"ok" false "error" "backup-not-found" "path" backup-path}
      (if (= :blob (:stage fetched))
        {"ok" false "error" "backup-blob-fetch-failed" "status" (:status fetched)}
        {"ok" false "error" "backup-pointer-fetch-failed" "status" (:status fetched)}))))

(defn format-backup-restore-response
  "Formats `backup-restore` wire response across JVM and Node.js shells."
  [res {:keys [cmd-key? restored-flag?]}]
  (if (:ok? res)
    (cond-> {"ok" true
             "seq" (:seq res)
             "cid" (:cid res)
             "path" (:path res)
             "summary" (:summary res)}
      cmd-key? (assoc "cmd" "backup-restore")
      restored-flag? (assoc "restored" true))
    (cond-> {"ok" false
             "error" (name (or (:error res) :backup-restore-failed))}
      cmd-key? (assoc "cmd" "backup-restore"))))

(defn apply-startup-diagnostics-to-state
  "Pure reducer folding identity and state-load diagnostics into `initial-state`,
   stamping `:keystore-security-tier` and `:pending-corrupt-auto-restore?`."
  [initial-state identity load-diags]
  (let [id-diags (vec (or (:diagnostics identity) []))
        all-diags (into id-diags (or load-diags []))
        corrupt-fallback? (boolean (some #(= :local-state-corrupt-fallback (:reason %)) load-diags))
        st-with-diags (reduce (fn [acc d]
                                (if-let [r (:reason d)]
                                  (update-in acc [:diagnostics r] (fnil inc 0))
                                  acc))
                              initial-state
                              all-diags)]
    {:all-diags all-diags
     :state (cond-> (assoc st-with-diags
                           :keystore-security-tier
                           (or (:keystore-security-tier identity)
                               (:keystore-security-tier st-with-diags)
                               :ephemeral-memory))
              corrupt-fallback? (assoc :pending-corrupt-auto-restore? true))}))

(defn walk-vcs-import-dir!
  "Cross-platform symlink-hardened VCS source directory walker shared by JVM `shell/light_node.clj`
   and Node.js `node_main.cljs`. Uses `fs-io` hooks (`:init-root`, `:real-path`, `:within-root?`,
   `:list-children`, `:rel-path`, `:stat-child`, `:read-regular`)."
  [in-dir {:keys [max-checkout-bytes max-file-bytes max-tree-entries]} fs-io]
  (let [{:keys [init-root real-path within-root? list-children rel-path stat-child read-regular]} fs-io]
    (try
      (let [root-info (init-root (str in-dir))]
        (if-not (:ok? root-info)
          (or (:error-map root-info) {:ok? false :error :vcs-invalid-source-dir :detail {:in-dir (str in-dir)}})
          (let [{:keys [abs-root real-root]} root-info]
            (loop [stack [abs-root] entries [] total-bytes 0]
              (if (empty? stack)
                {:ok? true :entries entries}
                (let [cur (peek stack)
                      rem-stack (pop stack)
                      cur-real (real-path cur)]
                  (if-not (and cur-real (within-root? cur-real real-root))
                    {:ok? false :error :vcs-symlink-not-supported :detail {:path (str cur)}}
                    (let [children (vec (sort-by :name (or (list-children cur) [])))
                          step-res
                          (loop [cs children sub-dirs [] acc-entries entries acc-bytes total-bytes]
                            (if (empty? cs)
                              {:ok? true :dirs sub-dirs :entries acc-entries :total-bytes acc-bytes}
                              (let [{:keys [name path]} (first cs)]
                                (if (= ".git" name)
                                  (recur (rest cs) sub-dirs acc-entries acc-bytes)
                                  (let [rel (rel-path abs-root path)
                                        {:keys [symlink? dir? file? abs-dir]} (stat-child path)]
                                    (cond
                                      symlink?
                                      {:ok? false :error :vcs-symlink-not-supported :detail {:path rel}}

                                      dir?
                                      (let [sub-real (real-path path)]
                                        (if-not (and sub-real (within-root? sub-real real-root))
                                          {:ok? false :error :vcs-symlink-not-supported :detail {:path rel}}
                                          (recur (rest cs) (conj sub-dirs (or abs-dir path)) acc-entries acc-bytes)))

                                      (not file?)
                                      {:ok? false :error :vcs-invalid-source-dir :detail {:path rel}}

                                      (not (vcs-patch/valid-vcs-path? rel))
                                      {:ok? false :error :vcs-invalid-path :detail {:path rel}}

                                      (>= (count acc-entries) (long max-tree-entries))
                                      {:ok? false :error :vcs-tree-too-large :detail {:max-tree-entries max-tree-entries}}

                                      :else
                                      (let [rd (read-regular path rel max-file-bytes)]
                                        (if-not (:ok? rd)
                                          rd
                                          (let [next-tot (+ acc-bytes (long (:size rd)))]
                                            (if (> next-tot (long max-checkout-bytes))
                                              {:ok? false :error :vcs-checkout-too-large
                                               :detail {:total-bytes next-tot :max-checkout-bytes max-checkout-bytes}}
                                              (recur (rest cs)
                                                     sub-dirs
                                                     (conj acc-entries {:path rel :bytes (:bytes rd) :mode (:mode rd)})
                                                     next-tot)))))))))))]
                      (if-not (:ok? step-res)
                        step-res
                        (recur (into rem-stack (rseq (:dirs step-res)))
                               (:entries step-res)
                               (:total-bytes step-res)))))))))))
      (catch #?(:clj Exception :cljs :default) e
        {:ok? false :error :vcs-invalid-source-dir
         :detail {:message #?(:clj (.getMessage e) :cljs (or (.-message e) (str e)))}}))))

(defn make-serve-rpc-reply-fn
  "Shared `serve` peer-RPC command reply dispatcher for JVM `shell/light_node.clj` and Node.js `node_main.cljs`."
  [{:keys [state-atom conn-atom identity state-file opts handle-cmd-fn build-cmd-opts-fn
           send-routed! p2p-peers-atom ingress-peers-atom save-state-async!]}]
  (fn [cmd-map]
    (let [skey (or (:privkey-bytes identity) (:key-provider identity))
          res-box (volatile! nil)]
      (swap! state-atom
             (fn [st]
               (let [r (handle-cmd-fn st cmd-map skey (build-cmd-opts-fn st identity opts))]
                 (vreset! res-box r)
                 (:state r))))
      (when-let [r @res-box]
        (when-let [envs (seq (:net-envelopes r))]
          (send-routed! envs (:send-fn @conn-atom) p2p-peers-atom ingress-peers-atom state-atom skey))
        (when state-file
          (try (save-state-async! state-file @state-atom)
               (catch #?(:clj Exception :cljs :default) _ nil)))))))
