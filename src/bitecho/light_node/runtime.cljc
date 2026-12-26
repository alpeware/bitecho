(ns bitecho.light-node.runtime
  "Shared pure Sans-IO `.cljc` runtime lifecycle & command-routing helpers for
   Bitecho light nodes (`BIP-037` Wave 6 §B / §A4 Shell Diet; Rules 2, 4, 5).
   Eliminates cross-shell duplication between `bitecho.node-main` (Node.js) and
   `bitecho.shell.light-node` (JVM) across `run-serve!`, `run-one-shot!`,
   `handle-serve-line!`, `dial-p2p-peer!`, `route-net-envelope!`, and
   `run-auto-sync-tick!`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config.flags :as flags]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.sync.core :as sync-core]
            [clojure.string :as str]
            [datachannel.mdns :as mdns]))

;; =============================================================================
;; 1. Startup State Hydration & Security-Flags Echo (`run-serve!` + `run-one-shot!`)
;; =============================================================================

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
                                (contains? bootstrap :economy-enabled?) (assoc :economy-enabled? (boolean (:economy-enabled? bootstrap)))
                                (:burn-floor bootstrap) (assoc :burn-floor (long (:burn-floor bootstrap)))
                                (:min-signaling-burn bootstrap) (assoc :min-signaling-burn (long (:min-signaling-burn bootstrap)))
                                (:principal-id opts) (assoc :principal-id (:principal-id opts))
                                (:sig-alg opts) (assoc :sig-alg (:sig-alg opts))
                                (:kem-keys opts) (assoc :kem-keys (:kem-keys opts))
                                (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                                (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts)))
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
                               (:principal-id opts) (assoc :principal-id (:principal-id opts))
                               (:sig-alg opts) (assoc :sig-alg (:sig-alg opts))
                               (:kem-keys opts) (assoc :kem-keys (:kem-keys opts))
                               (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
                               (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts)))
                               (contains? bootstrap :economy-enabled?) (assoc :economy-enabled? (boolean (:economy-enabled? bootstrap)))
                               (:burn-floor bootstrap) (assoc :burn-floor (long (:burn-floor bootstrap)))
                               (:min-signaling-burn bootstrap) (assoc :min-signaling-burn (long (:min-signaling-burn bootstrap))))))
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
             st (:state dac-rec)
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
             stdout-evs (into (vec (when (and reconciled-res (:reconciled? reconciled-res))
                                     (:stdout-events reconciled-res)))
                              (:stdout-events dac-rec))]
         {:ok? true
          :state st
          :stdout-events stdout-evs
          :security-flags-event {"event" "startup-security-flags" "security_flags" sec-echo}
          :needs-save? (boolean (or (and reconciled-res (:reconciled? reconciled-res))
                                    (seq (:effects dac-rec))))})))))

;; =============================================================================
;; 2. Relay URL & Command Execution Classification (`handle-serve-line!` + `run-one-shot!`)
;; =============================================================================

(defn resolve-effective-relay-url
  "Resolves the effective normalized relay base URL from CLI opts, validated `--relay-urls` pool
   (first valid `http(s)://` URL when `--relay-url` is omitted), environment, bootstrap descriptor,
   or canonical `bitecho.org` default."
  [opts bootstrap env-relay-url]
  (let [pool-first (some relay/normalize-valid-relay-url
                         (or (:relay-urls opts) (:relay_urls opts)))
        raw (or (:relay-url opts)
                (:relay_url opts)
                (get-in opts [:relay :url])
                pool-first
                env-relay-url
                (:relay-url bootstrap)
                (get-in bootstrap [:relay :url])
                (when (= "bitecho.org" (:domain bootstrap)) "https://ns1.bitecho.org"))]
    (when (and (string? raw) (not (str/blank? raw)))
      (relay/normalize-relay-base-url raw))))

(defn effective-artifact-domain-verb
  "Maps canonical alias verbs (`put`/`get`/`list`) with artifact/storage targets
   to their domain verb string."
  [verb cmd-map]
  (let [v (str (or verb (when (map? cmd-map) (get cmd-map "cmd")) ""))]
    (case v
      "put" (if (or (get cmd-map "path") (:path cmd-map)) "artifact-put" "storage-put")
      "get" (if (or (get cmd-map "path") (:path cmd-map) (get cmd-map "cid") (:cid cmd-map)) "artifact-get" "storage-get")
      "list" (if (or (get cmd-map "prefix") (:prefix cmd-map)) "artifact-list" "storage-list")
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
        local-only? (boolean (or (get m "local_only") (get m "local-only") (:local-only m)))
        shuttle-verb? (contains? shuttle-verbs v)
        sync-explicit? (boolean (or (:sync? opts) (get m "sync") (:sync? m)))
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
        raw-ms (or (get cmd-map "timeout_ms")
                   (get cmd-map "timeout-ms")
                   (:timeout-ms cmd-map)
                   (:timeout-ms opts)
                   max-ms)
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
        events (when (map? resp) (or (get resp "events") (:events resp)))
        waiting? (and (map? resp)
                      (true? (or (get resp "ok") (:ok resp)))
                      (or (true? (or (get resp "park") (:park resp)))
                          (true? (or (get resp "timeout") (:timeout resp)))))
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
                   (or (get cmd-map "subnet_id")
                       (get cmd-map "subnet-id")
                       (:subnet-id cmd-map)
                       (get cmd-map "subnet")
                       (:subnet cmd-map)))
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
                 raw-host (when (map? cand) (or (:host cand) (:ip cand)))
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
  (let [raw-to (or (:to env) (:target-pubkey env) (:peer env))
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

      (and (string? relay-url) (not (str/blank? relay-url)))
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
                 (-> (update-in [:diagnostics :auto-sync-stalled] (fnil inc 0))
                     (update-in [:diagnostics :finalized-epoch-stalled] (fnil inc 0))))]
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
  (long (or (get cmd-map "wait_open_ms")
            (get cmd-map "wait-open-ms")
            (get cmd-map :wait-open-ms)
            (get cmd-map :wait_open_ms)
            0)))

(defn extract-cmd-relay-url
  "Resolves the effective relay URL for a command map, falling back to `default-relay-url`."
  [cmd-map default-relay-url]
  (or (get cmd-map "relay_url")
      (get cmd-map "relay-url")
      (:relay-url cmd-map)
      default-relay-url))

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
        connect-explicit? (true? (or (get cmd-map "connect") (:connect cmd-map)))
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
                                     (or (:p2p-direct? %) (:p2p-broadcast? %)
                                         (:p2p-direct? m) (:p2p-broadcast? m)))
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
    (and (string? relay-url) (not (str/blank? relay-url)))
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
                      (or (:ingress-host node) (:ip node) "127.0.0.1")
                      (or (:ip node) "127.0.0.1"))
        target-port (case transport
                      :connect (int (or (:ingress-port node) (:agent-tcp-port node) (:agent-port node) 443))
                      :tcp (int (or (:agent-tcp-port node) (:agent-port node) (:port node) 5010))
                      (int (or (:agent-port node) (:port node) 5010)))]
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
            [(update-in rt [:diagnostics :ignored-stale] (fnil inc 0)) [diag]])

          (> ev-gen cur-gen)
          (let [diag {:effect :diagnose :reason :unexpected-runtime-generation
                      :event-type :conn-open :event-gen ev-gen :current-gen cur-gen}]
            [rt [diag]])

          (not= :connecting cur-phase)
          (let [diag {:effect :diagnose :reason :unexpected-runtime-phase
                      :event-type :conn-open :phase cur-phase :generation cur-gen}]
            [(update-in rt [:diagnostics :unexpected-runtime-phase] (fnil inc 0)) [diag]])

          :else
          [(assoc-in rt [:conn :phase] :open) []]))

      :conn-close
      (let [ev-gen (long (or (:generation event) 0))
            reason (or (:reason event) :closed)]
        (if (< ev-gen cur-gen)
          (let [diag {:effect :diagnose :reason :stale-runtime-generation
                      :event-type :conn-close :event-gen ev-gen :current-gen cur-gen :close-reason reason}]
            [(update-in rt [:diagnostics :ignored-stale] (fnil inc 0)) [diag]])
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
            [(update-in rt [:diagnostics :rpc-duplicate-register] (fnil inc 0)) [diag]])
          [(assoc-in rt [:rpc :pending req-id] {:op op :registered? true}) []]))

      (:rpc-complete :rpc-timeout)
      (let [req-id (str (:req-id event))]
        (if-not (contains? (get-in rt [:rpc :pending]) req-id)
          (let [diag {:effect :diagnose :reason :rpc-unknown-or-settled
                      :event-type etype :req-id req-id}]
            [(update-in rt [:diagnostics :rpc-unknown-or-settled] (fnil inc 0)) [diag]])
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

(defn derive-cold-boot-mldsa65-signer
  "Pure helper deriving a deterministic ephemeral ML-DSA-65 transport signer for unrotated
   cold-boot unlocked identities (no rotated `echp1` `:principal-id`), matching browser
   `hydrate-browser-live-mldsa65!`. Returns `nil` when locked or rotated without ML-DSA-65 SK."
  [ident pqc-opts]
  (let [exp-pid (or (:principal-id pqc-opts) (:principal-id ident))
        rotated? (and (string? exp-pid) (not (str/blank? exp-pid))
                      (str/starts-with? (str/lower-case (str/trim exp-pid)) "echp1"))
        prov (:key-provider ident)
        raw-sk (or (:privkey-bytes ident) (get-in ident [:keypair :private-key]) (get-in ident [:keypair :private]))]
    (when (and (not rotated?) (not (:disable-derived-mldsa65? ident)) (or prov raw-sk))
      (when-let [seed (or (when prov
                            (try (kp/derive-domain-key prov "bitecho-bip047-mldsa65-seed-v2")
                                 (catch #?(:clj Throwable :cljs :default) _ nil)))
                          (when (fressian/bytes? raw-sk)
                            (crypto/sha256 (fressian/concat-bytes (fressian/utf8->bytes "bitecho-bip047-mldsa65-seed-v2:") raw-sk))))]
        (let [dkp (try (pqc/mldsa65-keygen-deterministic seed) (catch #?(:clj Throwable :cljs :default) _ nil))]
          (when (:ok? dkp)
            {:signer-alg :mldsa65
             :signer-pk (:public-key dkp)
             :signer-sk (:private-key dkp)
             :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key dkp)))}))))))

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
