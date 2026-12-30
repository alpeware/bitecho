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
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record :as core-record]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.defense.core :as defense]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.light-node.cli :as cli]
            [bitecho.observability.telemetry-archive :as tarchive]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.schema :as schema]
            [bitecho.shell.kernel-exec :as kernel-exec]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.state.root :as state-root]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as rpc]
            [bitecho.vcs.checkout :as vcs-checkout]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.string :as str]
            [datachannel.mdns :as mdns]))

(def ^:private inc0 (fnil inc 0))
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
                                 true (into (keep #(when (contains? opts %) [% (boolean (get opts %))])
                                                  [:require-pqc-identity? :require-pqc? :envelope-v2-read? :envelope-v2-pin-enforce?]))
                                 (contains? opts :envelope-v2-explicit-cli-keys) (assoc :envelope-v2-explicit-cli-keys (set (:envelope-v2-explicit-cli-keys opts))))
             dac-rec (flags/reconcile-trusted-dac-anchors initial-state-raw
                                                          (:trusted-dac-anchors-spec opts)
                                                          (:trusted-dac-anchors bootstrap))
             gen-rec (hub-pers/reconcile-network-genesis-cid (:state dac-rec)
                                                             (or (:network-genesis-cid opts)
                                                                 (:network-genesis-cid bootstrap)))
             st (:state gen-rec)
             sec-echo (flags/security-flags->wire
                       (flags/build-security-flags-echo
                        (into (select-keys st [:subnet-id :trusted-dac-anchors :trusted-dac-anchors-provenance
                                               :trusted-deploy-authorities :pin-version :auto-update-pointer
                                               :keystore-security-tier :principal-id :sig-alg
                                               :require-pqc-identity? :require-pqc?])
                              (concat
                               [[:subnet-id-overridden? (boolean (:subnet-id-overridden? st false))]
                                [:enable-peer-devops-admin? (boolean (:enable-peer-devops-admin? opts))]]
                               (map (fn [k] [k (if (contains? st k) (boolean (get st k)) true)])
                                    [:envelope-v2-read? :envelope-v2-emit? :envelope-v2-pin-enforce?])))))
             stdout-evs (into (into (vec (when (and reconciled-res (:reconciled? reconciled-res))
                                           (:stdout-events reconciled-res)))
                                    (:stdout-events dac-rec))
                              (:stdout-events gen-rec))]
         (merge (hub-common/native->compat
                 (hub-common/hub-fx st {:stdout stdout-evs :extra (:effects gen-rec)}))
                {:ok? true
                 :effects (:effects gen-rec)
                 :security-flags-event {"event" "startup-security-flags" "security_flags" sec-echo}
                 :needs-save? (boolean (or (and reconciled-res (:reconciled? reconciled-res)) (seq (:effects dac-rec)) (schema/kget-some gen-rec :cleared? :recorded?)))}))))))

;; =============================================================================
;; 2. Relay URL & Command Execution Classification (`handle-serve-line!` + `run-one-shot!`)
;; =============================================================================

(defn resolve-effective-relay-url
  "Resolves the effective normalized relay base URL from CLI opts, validated `--relay-urls` pool
   (first valid `http(s)://` URL when `--relay-url` is omitted), environment, bootstrap descriptor,
   or canonical `bitecho.org` default."
  [opts bootstrap env-relay-url]
  (let [pool-first (some relay/normalize-valid-relay-url
                         (schema/kget-some opts :relay-urls :relay_urls))
        raw (or (schema/kget-some opts :relay-url :relay_url) (get-in opts [:relay :url]) pool-first env-relay-url (:relay-url bootstrap) (get-in bootstrap [:relay :url]) (when (= "bitecho.org" (:domain bootstrap)) "https://ns1.bitecho.org"))]
    (when (schema/non-blank-str? raw)
      (relay/normalize-relay-base-url raw))))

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
        eff-domain-verb (cli/effective-artifact-domain-verb v m)
        local-only? (boolean (schema/kget-some m "local_only" "local-only" :local-only))
        shuttle-verb? (contains? shuttle-verbs v)
        sync-explicit? (boolean (or (:sync? opts) (schema/kget-some m "sync" :sync?)))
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
        raw-ms (or (schema/kget-some cmd-map "timeout_ms" "timeout-ms" :timeout-ms) (:timeout-ms opts) max-ms)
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
        events (when (map? resp) (schema/kget-some resp "events" :events))
        waiting? (and (map? resp)
                      (true? (schema/kget-some resp "ok" :ok))
                      (or (true? (schema/kget-some resp "park" :park))
                          (true? (schema/kget-some resp "timeout" :timeout))))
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
  (let [base (set (or (hub-common/effective-subscribed-subnets state) []))
        explicit (when (map? cmd-map)
                   (schema/kget-some cmd-map "subnet_id" "subnet-id" :subnet-id "subnet" :subnet))
        merged (cond-> base
                 (and (some? explicit) (not (str/blank? (str explicit))))
                 (conj (str/trim (str explicit))))]
    (vec (sort merged))))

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
                 raw-host (when (map? cand) (schema/kget-some cand :host :ip))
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
  (let [raw-to (schema/kget-some env :to :target-pubkey :peer)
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

      (schema/non-blank-str? relay-url)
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
                 :stall-duration-ms (:stall-duration-ms sync-st')
                 :sleep-wake-gap-detected? (boolean (:sleep-wake-gap-detected? sync-st'))
                 :last-sleep-wake-gap-ms (:last-sleep-wake-gap-ms sync-st')}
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
  (long (or (schema/kget-some cmd-map "wait_open_ms" "wait-open-ms" :wait-open-ms :wait_open_ms) 0)))

(defn extract-cmd-relay-url
  "Resolves the effective relay URL for a command map, falling back to `default-relay-url`."
  [cmd-map default-relay-url]
  (or (schema/kget-some cmd-map "relay_url" "relay-url" :relay-url) default-relay-url))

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
        connect-explicit? (true? (schema/kget-some cmd-map "connect" :connect))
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
                                     (or (:p2p-direct? %) (:p2p-broadcast? %) (schema/kget-some m :p2p-direct? :p2p-broadcast?)))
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
    (schema/non-blank-str? relay-url)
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
                      (or (schema/kget-some node :ingress-host :ip) "127.0.0.1")
                      (or (:ip node) "127.0.0.1"))
        target-port (case transport
                      :connect (int (or (schema/kget-some node :ingress-port :agent-tcp-port :agent-port) 443))
                      :tcp (int (or (schema/kget-some node :agent-tcp-port :agent-port :port) 5010))
                      (int (or (schema/kget-some node :agent-port :port) 5010)))]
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

(defn step-shutdown-once
  "Pure idempotent shutdown transition `[rt first-shutdown?]` for serve control state."
  [rt]
  (if (true? (get-in rt [:control :shutting-down?]))
    [rt false]
    [(assoc-in rt [:control :shutting-down?] true) true]))

(defn step-control-enqueue
  "Pure serialized control-line enqueue transition `[rt next-line-or-nil]`."
  [rt line]
  (let [q (conj (vec (get-in rt [:control :queue] [])) line)]
    (if (true? (get-in rt [:control :processing?]))
      [(assoc-in rt [:control :queue] q) nil]
      [(-> rt (assoc-in [:control :queue] (vec (rest q))) (assoc-in [:control :processing?] true))
       (first q)])))

(defn step-control-complete
  "Pure serialized control-line completion transition `[rt next-line-or-nil]`."
  [rt]
  (let [q (vec (get-in rt [:control :queue] []))]
    (if (empty? q)
      [(assoc-in rt [:control :processing?] false) nil]
      [(-> rt (assoc-in [:control :queue] (vec (rest q))) (assoc-in [:control :processing?] true))
       (first q)])))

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
  (let [raw-q (schema/kget-some cmd-map "datalog" "query" :datalog :query)
        parsed (cap-dl/parse-datalog-rpc-query raw-q)
        pqc-opts (identity->pqc-cmd-opts identity)
        fail-mode-b! (fn [diag-k err-str & [extra-resp extra-diag]]
                       (let [st' (swap! state-atom fx/record-diag diag-k)]
                         (on-done (hub-common/native->compat
                                   (hub-common/hub-fx st'
                                                      {:reply (merge {"ok" false "mode" "mode-b" "error" err-str} extra-resp)
                                                       :extra [(merge {:fx/type :fx/diagnose :reason diag-k} extra-diag)]})))))]
    (if-not (:ok? parsed)
      (on-done (hub-dispatch/handle-command @state-atom cmd-map (:privkey-bytes identity) pqc-opts))
      (let [parsed-q (:q parsed)
            sub-raw (schema/kget-some cmd-map "subnet_id" "subnet-id" :subnet-id)
            sub-clean (when (schema/non-blank-str? sub-raw) (str/trim sub-raw))
            eff-q (if (and (map? parsed-q) (nil? (:subnet-id parsed-q)) sub-clean)
                    (assoc parsed-q :subnet-id sub-clean)
                    parsed-q)
            req-sub (or sub-clean (when (map? eff-q) (:subnet-id eff-q)) (:subnet-id @state-atom))
            explicit-cmd-relay (schema/kget-some cmd-map "relay_url" "relay-url" :relay-url)
            pool-relay (first (remove str/blank? (schema/kget-some cmd-map "relay_urls" :relay-urls)))
            raw-relay (or (when (schema/non-blank-str? explicit-cmd-relay) explicit-cmd-relay)
                          default-relay-url pool-relay
                          (first (extract-cmd-relay-urls cmd-map default-relay-url)))
            eff-relay (when (schema/non-blank-str? raw-relay)
                        (or (relay/normalize-relay-base-url raw-relay)
                            (str/replace (str/trim raw-relay) #"/+$" "")))
            explicit-relay? (boolean (schema/non-blank-str? explicit-cmd-relay))
            cmd-relay-only? (boolean (or (schema/kget-some cmd-map "relay_only" "relay-only" :relay-only?) (:relay-only? opts)))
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
                pk-hex (or (schema/kget-some identity :pubkey-hex :pubkey) (schema/kget-some st0 :pubkey-hex :pubkey))
                sk (or (:privkey-bytes identity) (:privkey-bytes st0))
                voucher (schema/kget-some cmd-map "voucher" :voucher)
                dac-id (schema/kget-some cmd-map "spend_dac_id" :spend-dac-id)
                tms (or (schema/kget-some cmd-map "timeout_ms" :timeout-ms) (:timeout-ms opts))
                snap-keys (or (:env2-snapshot-keys io) (:env2-snapshot-keys opts))
                req-map (cond-> {:query eff-q :datalog eff-q}
                          req-sub (assoc :subnet req-sub)
                          (map? voucher) (assoc :voucher voucher)
                          (schema/non-blank-str? dac-id) (assoc :spend-dac-id dac-id))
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
                 (let [err-val (or (schema/kget-some rpc-res :rpc-error :error) :datalog-query-failed)]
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
                       eff-qc (or (:chain-state-qc opts) (schema/kget-some st :chain-state-qc :last-verified-chain-state-qc))
                       eff-gen (long (or (:release-generation opts)
                                         (get-in st [:mode-b-floors :release-generation])
                                         (:release-generation eff-anchors)
                                         1))
                       v-opts (cond-> {:local-clock-ms (long (or (:local-clock-ms opts) (rt-now-ms)))
                                       :release-generation eff-gen}
                                (map? eff-anchors) (assoc :trusted-root-anchors eff-anchors)
                                (schema/non-blank-str? eff-dig) (assoc :expected-trust-root-digest eff-dig)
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
                                         :min-remote-seq min-remote-seq
                                         :now-ms (long (or (:now-ms write-spec) (:now-ms cmd-map) (get cmd-map "now_ms") (rt-now-ms))))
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
  {:relay-url (or (schema/kget-some cmd-map "relay_url" "relay-url" :relay-url)
                  default-relay
                  (:relay-url opts))
   :subnet-id (str (or (schema/kget-some cmd-map "subnet_id" "subnet-id" :subnet-id)
                       (:subnet-id opts)
                       "bitecho.org/infra"))
   :slot (or (schema/kget-some cmd-map "slot" :slot) (:slot opts) default-slot)
   :voucher (schema/kget-some cmd-map "voucher" :voucher)
   :spend-dac-id (schema/kget-some cmd-map "spend_dac_id" :spend-dac-id)
   :min-expected-seq (schema/kget-some cmd-map "min_expected_seq" :min-expected-seq)
   :observed-hwm (schema/kget-some cmd-map "observed_hwm" :observed-hwm)})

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
          r (rt-adapter/step-atom-pair!
             state-atom
             (fn [st]
               (let [res (handle-cmd-fn st cmd-map skey (build-cmd-opts-fn st identity opts))]
                 [(:state res) res])))]
      (when r
        (when-let [envs (seq (:net-envelopes r))]
          (send-routed! envs (:send-fn @conn-atom) p2p-peers-atom ingress-peers-atom state-atom skey))
        (when state-file
          (try (save-state-async! state-file @state-atom)
               (catch #?(:clj Exception :cljs :default) _ nil)))))))

;; =============================================================================
;; Extracted from `bitecho.shell.light-node-shared` (BIP-069 Wave 2)
;; =============================================================================

(defn resp-ok? "Internal helper." [resp]
  (if (map? resp)
    (true? (cond
             (contains? resp :ok?) (:ok? resp)
             (contains? resp :ok) (:ok resp)
             :else (get resp "ok")))
    (true? resp)))

(defn conn-live? "Internal helper." [io conn-atom state-atom]
  (and conn-atom ((:connection-live? io) @conn-atom @state-atom)))

(defn sync-conn-diag! "Internal helper." [io state-atom conn-atom]
  ((:sync-conn-diagnostics! io) state-atom conn-atom))

(defn identity-pubkey "Internal helper." [identity]
  (schema/kget identity :pubkey-hex :pubkey))

(defn event-channel-id "Internal helper." [evt]
  (or (schema/kget evt :channel-id :stream-id) (get-in evt [:channel :id]) 0))

(defn unsupported-verb! "Internal helper." [done-one! verb]
  (done-one! {:response {"ok" false "error" "unsupported-in-runtime" "verb" (str verb)}}))

(defn item-envelope-hex "Internal helper." [item]
  (schema/kget item "envelope_hex" "envelope" :envelope_hex :envelope))

(defn last-relay-seq "Internal helper." [msgs since-mseq]
  (long (or (get (last msgs) "relay_seq") (get (last msgs) "relay-seq") since-mseq)))

(defn apply-config-pointer-env2-override
  "Wave 30B (W4) + Wave 32B (`31B L2`) + Wave 33 (`P2`): Extracts `:domains :envelope-v2`
   from a verified 2-of-3 `W4_MS` config pointer into runtime state
   `:config-pointer-env2-override` (or dissocs when absent/empty), enforcing a strict
   monotonic `:seq` replay guard (`:config-pointer-env2-seq`):
   - Same `:seq` with identical normalized `:domains :envelope-v2` is an idempotent 0-diag
     no-op (prevents 60s steady-state re-poll false trips on Stop Trigger #2).
   - Strict regression (`< prev-seq`), missing `:seq` after a sequenced pointer, OR
     same-`:seq` equivocation (different `:domains :envelope-v2`) is ignored with a counted
     diagnostic (`:config-pointer-env2-stale-seq`, Rule 5)."
  [state ptr]
  (let [st (or state {})
        prev-seq (:config-pointer-env2-seq st)
        new-seq (when (map? ptr) (:seq ptr))
        raw-ov (when (map? ptr) (get-in ptr [:domains :envelope-v2]))
        norm-ov (when (and (map? raw-ov) (seq raw-ov)) raw-ov)
        prev-ov (:config-pointer-env2-override st)
        same-seq-idempotent? (and (number? prev-seq)
                                  (number? new-seq)
                                  (= (long new-seq) (long prev-seq))
                                  (= norm-ov prev-ov))
        stale? (and (number? prev-seq)
                    (not same-seq-idempotent?)
                    (or (not (number? new-seq))
                        (<= (long new-seq) (long prev-seq))))]
    (cond
      same-seq-idempotent?
      st

      stale?
      (-> st
          (fx/record-diag :config-pointer-env2-stale-seq)
          (assoc-in [:diagnostics :last-config-pointer-env2-stale]
                    {:prev-seq (long prev-seq)
                     :seen-seq (when (number? new-seq) (long new-seq))}))

      :else
      (let [st' (if (number? new-seq)
                  (assoc st :config-pointer-env2-seq (long new-seq))
                  st)]
        (if norm-ov
          (assoc st' :config-pointer-env2-override norm-ov)
          (dissoc st' :config-pointer-env2-override))))))

(def env2-peer-probe-cooldown-ms "Internal helper." 60000)

(defn extract-statusz-env2-read?
  "Wave 34A: Pure extractor returning `true` iff a `/statusz` response map explicitly
   advertises `security_flags.env2_read == true` (keyword or string keys). Returns `false`
   for legacy/unknown/false responses so N-1 safety (`M3`) is preserved."
  [statusz]
  (if-not (map? statusz)
    false
    (let [sf (schema/kget statusz :security_flags "security_flags" :security-flags "security-flags")]
      (boolean
       (and (map? sf)
            (or (true? (get sf :env2_read))
                (true? (get sf "env2_read"))
                (true? (get sf :envelope-v2-read?))))))))

(defn resolve-mesh-peer-id
  "Internal helper."
  [st conn-res cli-opts explicit-peer-id]
  (or explicit-peer-id (when (map? conn-res) (or (get-in conn-res [:node :id]) (:relay-url conn-res))) (schema/kget cli-opts :peer-id :relay-url) (:relay-url st)))

(defn assoc-dial-env2-ctx
  "Internal helper."
  [dial-info identity opts peer-id]
  (cond-> dial-info
    (and (map? dial-info) (map? identity))
    (assoc :env2-ctx (cond-> {:identity identity} (map? opts) (assoc :opts opts) peer-id (assoc :peer-id peer-id)))))

(def known-external-wire-effects
  "Allowlisted wire-ingress effect kinds intentionally handled outside `wire-effect-handlers`,
   mapped to their exact owning executor(s) per shell (Wave 14C, closes Axiom 2962 L3).
   Every kind added here MUST name its real executor(s) and is checked by the Wave 14C inventory test."
  {:diagnose {:executors ["passive diagnostic payload folded by shell/kernel telemetry collectors"]
              :source-markers []}
   :fx/diagnose {:executors ["bitecho.kernel/fold-diagnostics"]
                 :source-markers [{:path "src/bitecho/kernel.cljc" :contains "fold-diagnostics"}]}
   :http/post-directory {:executors ["shell/light_node_shared.cljc execute-planned-effects-async!"
                                     "browser_main.cljs :http/post-directory handler"]
                         :source-markers [{:path "src/bitecho/shell/light_node_shared.cljc" :contains ":http/post-directory"}
                                          {:path "src/bitecho/browser_main.cljs" :contains ":http/post-directory"}]}
   :http/replicate-pointer {:executors ["shell/light_node_shared.cljc execute-planned-effects-async!"]
                            :source-markers [{:path "src/bitecho/shell/light_node_shared.cljc" :contains ":http/replicate-pointer"}]}})

(defn wire-effect-handlers
  "BIP-062 Wave 2: Pure handler-map builder for canonical `kernel-exec/step-and-exec!`
   over bounded wire-ingress effects (`:http/fetch-keybox-bundle` + allowlisted external effects)."
  [io identity state-atom state-file event-out relay-url]
  (let [fetch-fn (:fetch-keybox-bundle! io)]
    (assoc (zipmap (keys known-external-wire-effects) (repeat (constantly nil)))
           :http/fetch-keybox-bundle
           (fn [eff]
             (if fetch-fn
               (do (fetch-fn eff identity state-atom state-file event-out relay-url) nil)
               (do (when state-atom
                     (swap! state-atom core-infra/bump-diagnostic-counter :keybox-fetch-handler-missing))
                   nil))))))

(defn wire-effect-exec-opts
  "BIP-062 Wave 2: Rule 5 `:on-diagnose!` options for canonical `kernel-exec/step-and-exec!`
   over bounded wire-ingress effects (zero silent drops)."
  [state-atom]
  {:on-diagnose!
   (fn [d]
     (when state-atom
       (case (:reason d)
         :effect-handler-threw (swap! state-atom core-infra/bump-diagnostic-counter :keybox-fetch-dispatch-failed)
         :unknown-effect-type (swap! state-atom core-infra/bump-diagnostic-counter :wire-effect-unknown)
         nil)))})

(defn apply-cas-cache!
  "Internal helper."
  [io state-file res state-atom]
  (when-let [f (and state-file (:execute-cache-effects! io))]
    (when-let [cfx (seq (hub-common/fx-cas-effects (:effects res)))]
      (f state-file cfx state-atom))))

(defn decide-p2p-peer-close
  "Pure Rule 4/5 decision helper (`Wave 12A` / Axiom M1 + Lumen L-note):
   Determines whether a delayed `:p2p-close-peer` effect (`{:peer :session-id :generation}`)
   matches the currently active peer handle `entry` or is stale and must be ignored.
   Returns `{:action (:close | :ignore-stale | :missing) :reason <kw-or-nil>}`."
  [entry close-info]
  (if-not (map? entry)
    {:action :missing}
    (let [entry-sid (:session-id entry)
          close-sid (:session-id close-info)
          entry-gen (schema/long0 (:generation entry))
          raw-close-gen (:generation close-info)
          close-gen (when (some? raw-close-gen) (long raw-close-gen))]
      (cond
        (and (schema/non-blank-str? entry-sid)
             (schema/non-blank-str? close-sid)
             (not= entry-sid close-sid))
        {:action :ignore-stale :reason :session-id-mismatch}

        (and (pos? entry-gen) (some? close-gen) (< close-gen entry-gen))
        {:action :ignore-stale :reason :stale-generation}

        :else
        {:action :close}))))

(defn close-p2p-peer-entry!
  "Boundary-shell executor (`Wave 12A` / `Wave 13C`, Rule 4 & Rule 5):
   Atomically checks `decide-p2p-peer-close` against `p2p-peers-atom` via `swap-vals!`
   before removing the entry (so a concurrent peer replacement is never clobbered),
   and invokes `:close-fn` ONLY on the matched removed handle. Counts `:p2p-peer-closed`,
   `:p2p-transport-close-failed`, or `:p2p-close-peer-stale-ignored` + `:ignored-stale`."
  [state-atom p2p-peers-atom _ingress-peers-atom close-info]
  (let [peer-pk (when (and (map? close-info) (:peer close-info))
                  (hub-common/normalize-pubkey-hex (:peer close-info)))
        [old-map _] (if (and p2p-peers-atom peer-pk)
                      (swap-vals! p2p-peers-atom
                                  (fn [m]
                                    (let [entry (get m peer-pk)
                                          d (decide-p2p-peer-close entry close-info)]
                                      (if (= :close (:action d))
                                        (dissoc m peer-pk)
                                        m))))
                      [nil nil])
        entry (when peer-pk (get old-map peer-pk))
        decision (decide-p2p-peer-close entry close-info)]
    (case (:action decision)
      :close
      (let [close-err (when-let [cf (:close-fn entry)]
                        (try
                          (cf)
                          nil
                          (catch #?(:clj Throwable :cljs :default) ex
                            (or (ex-message ex) (str ex)))))]
        (when state-atom
          (swap! state-atom
                 (fn [st]
                   (cond-> (hub-common/bump-diag st :p2p-peer-closed)
                     close-err (hub-common/bump-diag :p2p-transport-close-failed)))))
        (cond-> decision
          close-err (assoc :error close-err)))

      :ignore-stale
      (do
        (when state-atom
          (swap! state-atom
                 (fn [st]
                   (-> st
                       (hub-common/bump-diag :p2p-close-peer-stale-ignored)
                       (hub-common/bump-diag :ignored-stale)))))
        decision)

      decision)))

(defn response->exit-code
  "Pure helper: returns 1 when `resp` is a map with `\"ok\"` or `:ok` equal to `false`, else 0."
  [resp]
  (if (and (map? resp)
           (or (false? (get resp "ok"))
               (false? (:ok resp))))
    1
    0))

(def mcp-presync-verbs
  "Internal helper."
  #{"account" "sync-account" "sync" "transfer" "lock-intent" "release-intent" "refund-intent"
    "settle-intent" "signaling-burn" "bounty-create" "bounty-settle"
    "spend-dac-spend" "spend-dac-issue" "spend-dac-revoke"
    "vault-create" "vault-fund" "vault-status"
    "htlc-lock" "htlc-claim" "htlc-refund"})

(def mcp-readthrough-verbs
  "Internal helper."
  #{"verify-subnet-anchor" "capability-resolve" "capability-list"
    "bip-status" "artifact-list" "artifact-get" "storage-get" "storage-list"})

(defn- parse-optional-timeout-ms
  [raw]
  (cond
    (number? raw)
    #?(:clj (max 0 (long raw))
       :cljs (when (js/isFinite raw)
               (max 0 (long raw))))

    (string? raw)
    (let [s (str/trim raw)]
      (when-not (str/blank? s)
        #?(:clj (try
                  (max 0 (Long/parseLong s))
                  (catch NumberFormatException _
                    nil))
           :cljs (let [n (js/Number s)]
                   (when (and (not (js/isNaN n)) (js/isFinite n))
                     (max 0 (long n)))))))

    :else nil))

(defn off-lock-ctl-cmd?
  "Pure predicate: returns true when `cmd-or-map` targets a long-running chunked
   artifact verb that must execute off the daemon `cmd-lock`."
  [cmd-or-map]
  (contains? #{"artifact-put-chunked" "artifact-get-chunked"}
             (str (if (map? cmd-or-map) (schema/kget cmd-or-map "cmd" :cmd) cmd-or-map))))

(defn compute-ctl-timeout-ms
  "Pure timeout calculator for `run-ctl!` requests."
  [subverb cmd-map]
  (let [cmd-v (schema/kget cmd-map "cmd" :cmd)
        wait-set #{"wait" "wait-event"}
        eff-verb (if (contains? wait-set cmd-v) cmd-v subverb)
        raw-timeout (schema/kget cmd-map "timeout_ms" "timeout-ms" :timeout_ms :timeout-ms)
        wait? (or (contains? wait-set subverb) (contains? wait-set eff-verb))
        explicit-ms (when-not wait? (parse-optional-timeout-ms raw-timeout))
        with-exp (fn [base] (if explicit-ms (max base (+ 1000 explicit-ms)) base))]
    (cond
      wait? (if (schema/kget cmd-map "block" :block "until_event" "until-event" :until-event)
              (* 365 24 3600 1000)
              (+ 5000 (max 0 (schema/long0 raw-timeout 30000))))
      (contains? #{"put" "artifact-put" "get" "artifact-get" "artifact-put-chunked" "artifact-get-chunked"} eff-verb)
      (with-exp (cli/compute-ctl-request-timeout-ms eff-verb cmd-map))
      (contains? #{"export-state" "import-state"} subverb) (with-exp 30000)
      :else (if explicit-ms (+ 1000 explicit-ms) 10000))))

(defn compute-ctl-wait-server-timeout-ms
  "Pure server-side timeout calculator for `/ctl` `wait` / `wait-event` handlers
   (BUG-CTL-WAIT-BLOCK-DEFAULT-TIMEOUT).
   - Explicit `timeout_ms` / `timeout-ms` (numeric or numeric string) is always honored (clamped >= 0).
   - When omitted, `--block` (true / \"true\") or non-blank `--until-event` defaults to 365 days
     (matching `compute-ctl-timeout-ms`).
   - Otherwise defaults to 30000ms."
  [cmd-map]
  (let [m (when (map? cmd-map) cmd-map)
        raw-timeout (schema/kget m "timeout_ms" "timeout-ms" :timeout_ms :timeout-ms)
        explicit-ms (parse-optional-timeout-ms raw-timeout)]
    (if (some? explicit-ms)
      explicit-ms
      (let [raw-block (schema/kget m "block" :block)
            block-flag? (or (true? raw-block)
                            (= "true" raw-block))
            raw-until (schema/kget m "until_event" "until-event" :until_event :until-event)
            until-flag? (if (string? raw-until)
                          (not (str/blank? raw-until))
                          (boolean raw-until))]
        (if (or block-flag? until-flag?)
          (* 365 24 3600 1000)
          30000)))))

(defn run-ctl!
  "Shared cross-platform CPS-capable `ctl` client orchestrator.
   Supports `--cmd-file <json>` without a positional subverb via `:read-cmd-file-json`."
  [opts io]
  (let [eff-opts (if (and (nil? (:ctl-subverb opts))
                          (nil? (:ctl-cmd-map opts))
                          (string? (:cmd-file opts))
                          (fn? (:read-cmd-file-json io)))
                   (let [m ((:read-cmd-file-json io) (:cmd-file opts))]
                     (if (map? m) (assoc opts :ctl-cmd-map m) opts))
                   opts)
        state-dir (:state-dir eff-opts)
        emit! (:emit! io)
        finish! (or (:finish! io) (fn [r _code] r))
        subverb (:ctl-subverb eff-opts)
        pre-args (:ctl-pre-args eff-opts)
        subargs (:ctl-args eff-opts)
        explicit-cmd-map (:ctl-cmd-map eff-opts)
        opts eff-opts
        flag-check (when (and (string? subverb) (not (map? explicit-cmd-map)))
                     (schema/validate-ctl-flags subverb pre-args subargs))]
    (cond
      (and (map? flag-check) (false? (:ok? flag-check)))
      (let [err {"ok" false
                 "error" "unknown-cli-flag"
                 "verb" (:verb flag-check)
                 "unknown_flags" (:unknown-flags flag-check)
                 "valid_flags" (:valid-flags flag-check)
                 "hint" (:hint flag-check)}]
        (emit! err)
        (finish! err 1))

      (not ((:control-exists? io) state-dir))
      (let [err {"ok" false "error" "daemon-not-running" "hint" "start daemon with 'serve' first"}]
        (emit! err)
        (finish! err 1))

      :else
      (let [control-data ((:read-control-json io) state-dir)
            port (or (:control-port opts) (schema/kget control-data "port" :port))
            token (schema/kget control-data "token" :token)]
        (if-not (and port token (or subverb (map? explicit-cmd-map)))
          (let [err {"ok" false "error" "invalid-control-metadata-or-subverb"}]
            (emit! err)
            (finish! err 1))
          (let [base-cmd (if (map? explicit-cmd-map)
                           explicit-cmd-map
                           ((:build-cmd-map io) subverb subargs))
                cmd-map (cond-> base-cmd
                          (and (true? (:sync? opts))
                               (not (contains? base-cmd "sync"))
                               (not (contains? base-cmd :sync)))
                          (assoc "sync" true))
                eff-subverb (or subverb (schema/kget cmd-map "cmd" :cmd) "ctl")
                timeout-ms (compute-ctl-timeout-ms eff-subverb cmd-map)]
            ((:http-post-ctl! io)
             port token cmd-map timeout-ms
             (fn [{:keys [ok? status body error]}]
               (if-not ok?
                 (let [err {"ok" false "error" "control-request-failed" "message" (str error)}]
                   (emit! err)
                   (finish! err 1))
                 (if (= status 200)
                   (let [parsed ((:parse-json-or-raw io) body)
                         out-path (when (and (= (get cmd-map "cmd") "export-state")
                                             (map? parsed)
                                             (true? (get parsed "ok")))
                                    (let [p (get cmd-map "out")]
                                      (when (schema/non-blank-str? p) p)))]
                     (if (and out-path (:write-utf8! io))
                       (let [w-res ((:write-utf8! io) out-path body)]
                         (if (:ok? w-res)
                           (let [summary (cond-> {"ok" true "out" out-path}
                                           (some? (get parsed "size_bytes")) (assoc "size_bytes" (get parsed "size_bytes"))
                                           (some? (get parsed "sha256")) (assoc "sha256" (get parsed "sha256"))
                                           (some? (get parsed "epoch")) (assoc "epoch" (get parsed "epoch")))]
                             (emit! summary)
                             (finish! summary 0))
                           (let [err {"ok" false
                                      "error" "export-state-write-failed"
                                      "out" out-path
                                      "message" (str (:error w-res))
                                      "diagnose" {:fx/type :fx/diagnose
                                                  :reason :export-state-write-failed
                                                  :out out-path}}]
                             (emit! err)
                             (finish! err 1))))
                       (do
                         (if (map? parsed)
                           (emit! parsed)
                           ((:emit-raw! io) body))
                         (finish! parsed (if (and (map? parsed) (false? (get parsed "ok"))) 1 0)))))
                   (let [err {"ok" false "status" status "error" body}]
                     (emit! err)
                     (finish! err 1))))))))))))

(defn verify-and-apply-relay-snapshots!
  "Verifies signed relay chain-state snapshots against `trusted-validators-for-epoch`,
   enforces Wave 11A (Axiom Binding M1) epoch monotonicity/freshness when `:enforce-freshness?`
   is true, and applies the verified snapshot to `state-atom`. Returns `{:ok? ...}`."
  [state-atom bootstrap pubkey nonce opts relay-resp]
  (let [raw-snaps (or (schema/kget relay-resp "snapshots" :snapshots) [])
        signed-snaps (filterv #(or (get % "signature") (get % :signature)) raw-snaps)]
    (if-not (seq signed-snaps)
      {:ok? false
       :error (or (when-not (or (true? (get relay-resp "ok")) (true? (get relay-resp :ok)))
                    (schema/kget relay-resp "error" :error))
                  "no-verified-relay-snapshots")}
      (let [cur-st @state-atom
            snap-ep (reduce max 0 (map #(long (or (:finalized-epoch %) (get % "finalized-epoch") (get % "finalized_epoch") 0)) signed-snaps))
            trusted (hub-sync/trusted-validators-for-epoch
                     (assoc cur-st :bootstrap (or (:bootstrap cur-st) bootstrap))
                     snap-ep)
            verify-opts (assoc opts
                               :expected-pubkey pubkey
                               :expected-nonce nonce
                               :trusted-validators trusted
                               :min-network-generation (:network-generation cur-st)
                               :min-finalized-epoch (schema/long0 (:min-finalized-epoch opts)))
            q-res (hub-sync/verify-chain-state-quorum signed-snaps verify-opts)]
        (if-not (:ok? q-res)
          {:ok? false :error (:error q-res)}
          (let [snap (:snapshot q-res)
                verified-ep (long (or (:finalized-epoch snap) snap-ep 0))
                local-ep (long (or (get-in cur-st [:account :finalized-epoch]) (:finalized-epoch cur-st) 0))
                unchanged (schema/long0 (get-in cur-st [:runtime-ctx :relay-chain-state-unchanged-ticks]))
                fresh (if (:enforce-freshness? opts)
                        (rpc/evaluate-relay-chain-state-freshness
                         {:snap-finalized-epoch verified-ep
                          :local-finalized-epoch local-ep
                          :snap-network-generation (:network-generation snap)
                          :local-network-generation (:network-generation cur-st)
                          :consecutive-unchanged unchanged
                          :max-unchanged-ticks (:max-relay-unchanged-ticks opts)})
                        {:fresh? true :next-unchanged 0})]
            (if-not (:fresh? fresh)
              {:ok? false
               :stale-quorum? true
               :error :relay-chain-state-stale-quorum
               :diagnose (:diagnose fresh)}
              (do
                (swap! state-atom
                       (fn [st]
                         (-> (hub-sync/apply-verified-chain-state-snapshot st snap)
                             (assoc-in [:runtime-ctx :relay-chain-state-unchanged-ticks] (:next-unchanged fresh)))))
                {:ok? true :state @state-atom :quorum-result q-res}))))))))

(defn build-daemon-serve-args
  "Pure helper computing the `serve` argument vector for `run-daemon!` start/ensure."
  [raw-args state-dir]
  (let [filtered (vec (remove #{"--daemon" "daemon" "ensure" "start" "ctl"} (or raw-args [])))
        serve-args (into ["serve" "--keep-alive-eof"] (remove #(= % "serve") filtered))]
    (if (some #{"--state-dir"} serve-args)
      serve-args
      (into serve-args ["--state-dir" state-dir]))))

(defn make-validator-send-fn
  "Builds the shared Fressian-encoding `send-fn` for an active validator DataChannel
   with Rule 5 diagnostic reporting on encode/send failures."
  [client-node channel-id opts io]
  (let [cb-opts (cond-> {}
                  (:diagnostics-atom opts) (assoc :diagnostics-atom (:diagnostics-atom opts))
                  (:diagnose-fn opts) (assoc :diagnose-fn (:diagnose-fn opts)))]
    (fn [env]
      (if-let [cid @channel-id]
        (let [payload (try
                        (encode-outbound-v2-wire
                         env (:bytes-pred io)
                         (or (:mldsa65-signer opts) (when-let [id (:identity opts)] (let [pqc-opts (identity->pqc-cmd-opts id)] (when (and (:mldsa65-pk-hex pqc-opts) (:mldsa65-privkey-bytes pqc-opts)) {:pk-hex (:mldsa65-pk-hex pqc-opts) :privkey-bytes (:mldsa65-privkey-bytes pqc-opts)}))))
                         env2/wrap-agent-event-detailed env2/encode-agent-envelope-wire opts)
                        (catch #?(:clj Throwable :cljs :default) t
                          (let [err (str "encode-failed: " (or (ex-message t) (str t)))]
                            (when-let [ca (:conn-atom opts)]
                              ((:apply-conn-event! io) ca {:type :encode-failed :error err} cb-opts)
                              ((:sync-conn-diagnostics! io) (:state-atom opts) ca))
                            nil)))]
          (if (nil? payload)
            false
            (try
              ((:api-send! io) client-node payload cid)
              true
              (catch #?(:clj Throwable :cljs :default) t
                (let [err (str "send-failed: " (or (ex-message t) (str t)))]
                  (when-let [ca (:conn-atom opts)]
                    ((:apply-conn-event! io) ca {:type :send-failed :error err} cb-opts)
                    ((:sync-conn-diagnostics! io) (:state-atom opts) ca))
                  false)))))
        false))))

(defn run-daemon!
  "Shared cross-platform CPS-capable process supervisor (`start`, `stop`, `status`, `restart`, `ensure`)."
  [opts io on-done]
  (let [state-dir (:state-dir opts)
        _ (when state-dir ((:ensure-dir! io) state-dir))
        action (or (:daemon-action opts) "start")
        emit! (:emit! io)
        finish! (fn [res] (emit! res) (on-done res))]
    (case action
      "status"
      ((:check-status! io)
       state-dir
       (fn [st]
         (finish! (or st {"ok" false "running" false "error" "daemon-not-running"}))))

      "stop"
      (let [pid ((:read-daemon-pid io) state-dir)]
        (if (and pid (pos? (long pid)))
          ((:kill-pid-and-clean! io)
           state-dir (long pid)
           (fn []
             (finish! {"ok" true "stopped" true "pid" pid})))
          (finish! {"ok" true "stopped" false "status" "not-running"})))

      ("start" "ensure")
      ((:check-status! io)
       state-dir
       (fn [st]
         (if st
           (finish! (assoc st "already_running" true))
           (let [serve-args (build-daemon-serve-args (:raw-args opts) state-dir)
                 {:keys [pid alive? exit-code-fn log-tail-fn]} ((:spawn-serve! io) state-dir serve-args)
                 poll!
                 (fn poll! [attempts]
                   ((:check-status! io)
                    state-dir
                    (fn [st2]
                      (cond
                        st2 (finish! st2)
                        (and alive? (not (alive?)))
                        (finish! {"ok" false "error" "daemon-exited-early"
                                  "exit_code" (when exit-code-fn (exit-code-fn))
                                  "log" (when log-tail-fn (log-tail-fn))})
                        (>= attempts 60)
                        (finish! {"ok" false "error" "daemon-start-timeout" "pid" pid})
                        :else
                        ((:delay! io) 500 #(poll! (inc attempts)))))))]
             (poll! 0)))))

      "restart"
      (run-daemon!
       (assoc opts :daemon-action "stop")
       (assoc io :emit! (fn [_] nil))
       (fn [_]
         ((:delay! io) 500 #(run-daemon! (assoc opts :daemon-action "start") io on-done)))))))

(defn migrate-legacy-state-file!
  "Shared cross-platform crash-safe extract-before-compact migration of legacy
   bloated `state.fressian` into `<state-dir>/cache/blobs/<2>/<cid>` + `index.fressian`."
  [state-file decoded-state opts io]
  (let [ex (hub-pers/extract-legacy-inline-blobs decoded-state)]
    (if-not (:had-inline-blobs? ex)
      {:ok? true :migrated? false :state (:compacted-state ex) :effects []}
      (let [state-dir ((:parent-dir io) state-file)
            compacted (:compacted-state ex)
            compacted-bytes (hub-pers/encode-light-state compacted)
            pinned (set (or (:pinned-cids compacted) #{}))
            active (core-record/collect-state-pinned-cids compacted (:external-pinned-cids opts))
            host-free (if (contains? opts :host-free-bytes)
                        (:host-free-bytes opts)
                        ((:host-free-bytes io) state-dir))
            min-free (if (contains? opts :min-free-disk-bytes)
                       (:min-free-disk-bytes opts)
                       cache/default-min-free-disk-bytes)
            plan (cache/plan-migration-spill (:unique-blobs ex)
                                             {:pinned-cids pinned
                                              :active-pointer-cids active
                                              :host-free-bytes host-free
                                              :compacted-core-bytes ((:bytes-length io) compacted-bytes)
                                              :min-free-disk-bytes min-free
                                              :legacy-state-bytes ((:file-size io) state-file)})]
        (if-not (:ok? plan)
          (do
            ((:inc-diag! io) :migration-insufficient-disk-space)
            {:ok? false
             :error :migration-insufficient-disk-space
             :state decoded-state
             :effects (:effects plan)})
          (try
            (let [retained-set (set (:retained-cids plan))
                  idx0 (reduce (fn [idx cid]
                                 (let [info (get (:unique-blobs ex) cid)
                                       _ ((:write-cache-blob! io) state-dir cid (:bytes info))
                                       tier (cache/classify-tier cid pinned active)]
                                   (cache/record-put idx {:cid cid
                                                          :size-bytes (:size-bytes info)
                                                          :media-type (:media-type info)
                                                          :tier tier})))
                               (cache/init-cache-index)
                               (sort retained-set))
                  _ ((:save-cache-index! io) state-dir idx0)
                  _ ((:write-state-atomic! io) state-file compacted-bytes)
                  mig-diag {:fx/type :fx/diagnose
                            :reason :legacy-blobs-migrated-to-cache
                            :migrated-count (count retained-set)
                            :deduplicated-count (:deduplicated-count ex)
                            :spilled-tier2-count (count (:spilled-cids plan))
                            :corrupt-skipped-count (:corrupt-skipped-count ex)
                            :reclaimed-bytes (:reclaimed-bytes ex)}]
              ((:inc-diag! io) :legacy-blobs-migrated-to-cache)
              {:ok? true
               :migrated? true
               :state compacted
               :cache-index idx0
               :effects (conj (vec (:effects plan)) mig-diag)})
            (catch #?(:clj Exception :cljs :default) e
              ((:inc-diag! io) :migration-insufficient-disk-space)
              {:ok? false
               :error :migration-insufficient-disk-space
               :detail (or (ex-message e) (str e))
               :state decoded-state
               :effects [{:fx/type :fx/diagnose
                          :reason :migration-insufficient-disk-space
                          :detail (or (ex-message e) (str e))}]})))))))

(defn ordered-validator-candidates
  "Builds a deterministic, failover-prioritized list of validator candidate nodes.
   Prioritizes active home-set candidates, followed by the remaining bootstrap nodes
   sorted deterministically by name, and rotates the candidate list by validator-cursor."
  [bootstrap-descriptor home-set validator-cursor]
  (let [nodes-map (get bootstrap-descriptor :nodes {})
        norm-node-id (fn norm-id [item]
                       (cond
                         (keyword? item) item
                         (string? item) (keyword item)
                         (map? item) (norm-id (schema/kget item :node-id :id :node))
                         :else nil))
        normalized-home (vec (distinct (keep norm-node-id home-set)))
        all-node-keys (vec (sort-by name (keys nodes-map)))
        home-in-desc (filterv #(contains? nodes-map %) normalized-home)
        remainder-keys (remove (set home-in-desc) all-node-keys)
        ordered-keys (into (vec home-in-desc) remainder-keys)
        base-candidates (mapv (fn [k] (assoc (get nodes-map k) :node-id k)) ordered-keys)]
    (if (empty? base-candidates)
      []
      (let [n (count base-candidates)
            cursor #?(:clj (long (max 0 (or validator-cursor 0)))
                      :cljs (max 0 (or validator-cursor 0)))
            rot (mod cursor n)]
        (into (subvec base-candidates rot)
              (subvec base-candidates 0 rot))))))

(defn validate-node-fingerprints
  "Verifies DTLS fingerprints for all nodes in `descriptor`.
   Returns nil if valid, or `{:ok? false :error \"bad-fingerprint\"}` on mismatch."
  [descriptor]
  (let [nodes (vals (get descriptor :nodes {}))]
    (when (some (fn [node]
                  (let [raw-fp (:fingerprint node)]
                    (not (and (string? raw-fp)
                              (try (boolean (env2/normalize-fingerprint raw-fp))
                                   (catch #?(:clj Exception :cljs :default) _ false))))))
                nodes)
      {:ok? false :error "bad-fingerprint"})))

(defn build-reconnect-recovery-envelopes
  "Pure helper to build recovery envelopes upon reconnection: re-registers home-set
   if present and replays unacknowledged session outbox gossip envelopes."
  [state privkey-bytes]
  (if-not privkey-bytes
    []
    (let [home-set (:home-set state)
          home-set-envs (if (seq home-set)
                          (let [price #?(:clj (schema/long0 (get-in state [:rendezvous-policy :price]) 10)
                                         :cljs (or (get-in state [:rendezvous-policy :price]) 10))
                                pub (:pubkey state)
                                curr-epoch (:epoch state)
                                ice-ufrag (get-in state [:ice-creds :ufrag])
                                ice-pwd (get-in state [:ice-creds :pwd])
                                env-curr (hub-session/build-home-set-envelope pub privkey-bytes home-set price curr-epoch ice-ufrag ice-pwd)
                                env-nil (hub-session/build-home-set-envelope pub privkey-bytes home-set price nil ice-ufrag ice-pwd)]
                            [env-curr env-nil])
                          [])
          replay-envs (hub-session/build-unacked-replay-envelopes state privkey-bytes)]
      (into (vec home-set-envs) replay-envs))))

(defn node-dtls-info
  "Reads live negotiated DTLS version and key-exchange group from a `datachannel.api` node
   via optional `dtls-info-fn` (keeping `light_node_shared` free of `datachannel.dtls` so
   browser bundles never pull in Node-only `node:crypto`)."
  ([node]
   (node-dtls-info node nil))
  ([node dtls-info-fn]
   (when-let [eng (some-> node :state-atom deref :dtls/engine)]
     (cond
       (fn? dtls-info-fn) (dtls-info-fn eng)
       (map? eng) {:dtls-version (:dtls-version eng)
                   :dtls-group (:dtls-group eng)}
       :else nil))))

(defn conn-diagnostics-summary
  "Constructs diagnostic summary map from a connection state map."
  ([conn]
   (conn-diagnostics-summary conn nil))
  ([conn dtls-info-fn]
   (let [diag-count (count (or (:diagnostics conn) []))
         dtls-info (node-dtls-info (:node conn) dtls-info-fn)]
     (cond-> {:phase (name (or (:phase conn) :down))
              :generation (:generation conn 0)
              :last_error (:last-error conn)
              :dropped (:dropped conn 0)
              :ignored_stale (:ignored-stale conn 0)
              :consecutive_send_failures (:consecutive-send-failures conn 0)
              :validator_id (when-let [vid (:validator-id conn)] (name vid))
              :validator_cursor (:validator-cursor conn 0)
              :failover_count (:failover-count conn 0)
              :diagnostics_buffered #?(:clj (long diag-count) :cljs diag-count)
              :dtls_version (or (:dtls-version conn) (:dtls-version dtls-info))
              :dtls_group (or (:dtls-group conn) (:dtls-group dtls-info))}
       (:last-diagnostic conn) (assoc :last_diagnostic (:last-diagnostic conn))))))

(defn save-transport-floor!
  "BIP-042 §2.4: Persists ONLY the generation-tagged anti-rollback floor snapshot
   (`disco/build-floor-snapshot`) to `transport-floor.edn`."
  [conn-atom state-dir {:keys [floor-file-path write-utf8!]}]
  (when (and state-dir floor-file-path write-utf8!)
    (let [conn @conn-atom
          snap (disco/build-floor-snapshot (:disco conn) (:generation conn 0))
          floor-path (floor-file-path state-dir)]
      (try
        (write-utf8! floor-path (pr-str snap))
        {:ok? true :path floor-path}
        (catch #?(:clj Throwable :cljs :default) e
          {:ok? false :error #?(:clj (.getMessage ^Throwable e)
                                :cljs (or (.-message e) (str e)))})))))

(defn fx-diag? "Internal helper." [x] (= :fx/diagnose (:fx/type x)))

(defn init-lc "Internal helper." [m peer-id]
  (or (:shell-lifecycle m) (rt-adapter/init-shell-lifecycle {:peer-id (or peer-id :default)})))

(defn record-conn-diagnostic!
  "Records a connection-level diagnostic failure into `state-atom` under `:diagnostics`."
  [state-atom tag info]
  (when state-atom
    (swap! state-atom (fn [st]
                        (-> st
                            (fx/record-diag tag)
                            (assoc-in [:diagnostics :last-diagnostic]
                                      {:fx/type :fx/diagnose :tag tag :info info}))))))

(defn- deref-if [x]
  (if #?(:clj (instance? clojure.lang.IDeref x) :cljs (satisfies? IDeref x)) @x x))

(defn connection-live?
  "Checks if connection is marked ok and open, channel-id is present, and state is connected."
  [conn state]
  (and (boolean (:ok? conn))
       (or (nil? (:phase conn)) (= :open (:phase conn)))
       (not (false? (:connected? state)))
       (if-let [cid (:channel-id conn)] (some? (deref-if cid)) true)))

(defn sync-conn-diagnostics!
  "Synchronizes derived runtime liveness, conn-diagnostics summary, and live `:runtime-ctx`
   into `state-atom` across Node.js and JVM shells."
  ([state-atom conn-atom] (sync-conn-diagnostics! state-atom conn-atom nil))
  ([state-atom conn-atom {:keys [runtime on-telemetry! mesh-summary-fn]}]
   (when (and state-atom conn-atom)
     (let [c @conn-atom
           diag (conn-diagnostics-summary c)
           ms (when (fn? mesh-summary-fn) (mesh-summary-fn c))
           node? (= :nodejs runtime)
           open? (boolean (or (:ok? c) (and node? (#{:open :connected} (:phase c)))))
           cerr (when-not (and node? open?) (:error c))]
       (when (fn? on-telemetry!)
         (on-telemetry! {:conn-phase (or (:phase c) (if (:ok? c) :open :closed))
                         :conn-generation (schema/long0 (:generation c) 1)}))
       (swap! state-atom
              #(-> %
                   (assoc :connected? open? :connection-error cerr :conn-diagnostics diag)
                   (update :runtime-ctx merge
                           (cond-> {:conn (assoc c :diagnostics diag) :connected? open?}
                             runtime (assoc :runtime runtime)
                             (some? ms) (assoc :mesh-summary ms)))))))))

(defn bootstrap-load-opts
  "Builds options map for `load-bootstrap-descriptor!` from CLI `opts`, preserving
   `:require-pqc-identity?` and forwarding `--trusted-directory-pubkeys` as
   `:expected-authority-pubkey` when explicitly supplied."
  [opts]
  (let [tdp (:trusted-directory-pubkeys opts)
        m (cond-> {}
            (contains? opts :require-pqc-identity?)
            (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
            (seq tdp)
            (assoc :expected-authority-pubkey (set tdp)))]
    (when (seq m) m)))

(defn reconcile-archival-startup!
  "BIP-050 Wave 2 (`W2.5`): Non-blocking archival startup recovery shared by Node & JVM."
  [state identity opts]
  (tarchive/reconcile-archival-startup state (:archival-keyboxes identity) (or opts {})))

(defn reconcile-boot-mode-b-floors!
  "Reconciles durable `:mode-b-floors` at light-node boot (`W2.3`)."
  [state-file state-dir initial-state active-generation opts
   {:keys [inspect-marker! file-exists? save-state! unlink-and-fsync-marker!]}]
  (let [lkg? (boolean (:lkg-recovery? opts))
        mi (when (and state-dir lkg?) (inspect-marker! state-dir))
        pf (:mode-b-floors initial-state)
        qc (or (schema/kget opts :chain-state-qc :lkg-recovery-qc) (:last-verified-chain-state-qc initial-state))
        {:keys [ok? error action floors effects consume-marker?]}
        (state-root/check-floor-release-generation
         pf active-generation
         (cond-> {:lkg-recovery? lkg? :chain-state-qc qc}
           mi (merge (select-keys mi [:marker-mode :marker-fsynced?]))))]
    (if-not ok?
      {:ok? false :error error :state initial-state :effects effects}
      (let [st' (if (some? floors) (assoc initial-state :mode-b-floors floors) initial-state)]
        (when (and state-file (or (= :lkg-reset action) (not= pf floors)
                                  (and (= :missing-floors action) (file-exists? (str state-file)))))
          (when-let [f (:on-save-state! opts)] (f state-file))
          (save-state! state-file st'))
        (when (and consume-marker? (:present? mi))
          (let [mref (schema/kget mi :marker-path :marker-file)]
            (when-let [f (:on-unlink-marker! opts)] (f mref))
            (unlink-and-fsync-marker! mref)))
        {:ok? true :action action :state st' :effects effects}))))

(defn send-all-envelopes!
  "Transmits all envelopes using `send-fn` and returns true only if all succeeded.
   3-arity chains sequential async delivery via `(send-fn env cb)`."
  ([send-fn envelopes]
   (or (empty? envelopes) (and (fn? send-fn) (every? #(boolean (send-fn %)) envelopes))))
  ([send-fn envelopes cb]
   (let [done #(when (fn? cb) (cb %))]
     (letfn [(step [[e & more]]
               (cond
                 (nil? e) (done true)
                 (fn? send-fn) (send-fn e #(if % (step more) (done false)))
                 :else (done false)))]
       (step (seq envelopes))))))

(defn daemon-control-unreachable-error
  "Canonical fail-closed response when a live serve daemon's `/ctl` endpoint is unreachable."
  [pid port]
  {"ok" false
   "error" "daemon-control-unreachable"
   "pid" pid
   "port" port
   "status" "rejected"})

(defn prepare-daemon-delegation
  "Extracts daemon connection metadata, `--sync` / `--auto-sync` command enrichment, and
   verb-aware delegation timeout for `try-delegate-one-shot-to-daemon!`."
  [control-data cmd-map opts]
  (let [pid (schema/kget control-data "pid" :pid)
        port (or (:control-port opts) (schema/kget control-data "port" :port))
        token (schema/kget control-data "token" :token)
        verb (get cmd-map "cmd")
        eff-cmd (if (and (not (contains? cmd-map "sync"))
                         (not (contains? cmd-map :sync))
                         (or (true? (:sync? opts))
                             (and (:auto-sync? opts) (contains? #{"account" "escrows"} verb))))
                  (assoc cmd-map "sync" true)
                  cmd-map)
        timeout-ms (or (:timeout-ms opts)
                       (if (contains? #{"put" "artifact-put"} verb) 60000 15000))]
    {:pid pid :port port :token token :eff-cmd eff-cmd :timeout-ms timeout-ms}))

(defn verify-inband-quorum-snaps
  "Verifies collected validator `:chain-state-snapshot` maps against epoch-scoped trusted
   validators via `hub-sync/verify-chain-state-quorum`."
  [snaps bootstrap pubkey opts]
  (if (empty? snaps)
    {:ok? false :error "no-inband-snapshots-returned"}
    (let [snap-ep (reduce max 0
                          (map #(long (or (:finalized-epoch %)
                                          (get % "finalized-epoch")
                                          (get % "finalized_epoch")
                                          0))
                               snaps))
          trusted (hub-sync/trusted-validators-for-epoch (or (:state opts) {:bootstrap bootstrap}) snap-ep)]
      (hub-sync/verify-chain-state-quorum
       snaps
       (assoc opts
              :expected-pubkey pubkey
              :trusted-validators trusted
              :min-finalized-epoch (schema/long0 (:min-finalized-epoch opts)))))))

(defn resolve-inband-quorum-from-fetcher
  "Invokes injectable `:inband-snapshot-fetcher` and verifies returned snapshots via
   `verify-inband-quorum-snaps`."
  [fetcher bootstrap pubkey opts]
  (let [res (fetcher pubkey)]
    (if (and (map? res) (contains? res :ok?) (false? (:ok? res)))
      res
      (let [snaps (if (map? res) (or (:snapshots res) [res]) res)]
        (verify-inband-quorum-snaps snaps bootstrap pubkey opts)))))

(defn node-transport-ip
  "Extracts normalized transport IP string from a DataChannel node."
  [dc-node]
  (let [raw (or (some-> (:remote-addr dc-node) deref-if) (:routing-key dc-node))
        addr #?(:clj (if (instance? java.net.InetSocketAddress raw)
                       (or (some-> ^java.net.InetSocketAddress raw .getAddress .getHostAddress)
                           (.getHostString ^java.net.InetSocketAddress raw))
                       raw)
                :cljs raw)]
    (defense/extract-transport-ip addr)))

(defn check-daemon-status!
  "CPS-capable cross-platform daemon status probe via `<state-dir>/control.json`."
  [state-dir io on-done]
  (let [ctrl (let [c ((:read-control-json io) state-dir)] (when (map? c) c))
        port (schema/kget ctrl "port" :port)
        token (schema/kget ctrl "token" :token)
        pid (schema/kget ctrl "pid" :pid)]
    (if-not (and port token)
      (on-done nil)
      ((:post-ctl-http! io)
       port token {"cmd" "get"} 2000
       (fn [{:keys [ok? status body]}]
         (let [st (when (and ok? (= 200 status) (string? body)) ((:parse-json io) body))]
           (on-done (when (and (map? st) (get st "ok"))
                      (assoc st "running" true "pid" pid "control_port" port)))))))))

(defn try-delegate-one-shot-to-daemon!
  "CPS-capable cross-platform one-shot delegation to a running serve daemon."
  [state-dir cmd-map opts io on-done]
  (if-let [ctrl (let [c (when (and state-dir (map? cmd-map) (contains? cmd-map "cmd"))
                          ((:read-control-json io) state-dir))]
                  (when (map? c) c))]
    (let [{:keys [pid port token eff-cmd timeout-ms]}
          ((or (:prepare-delegation io) prepare-daemon-delegation) ctrl cmd-map opts)
          fail! #(on-done (when (and pid ((:pid-alive? io) pid)) (daemon-control-unreachable-error pid port)))]
      (if-not (and port token)
        (fail!)
        ((:post-ctl-http! io)
         port token eff-cmd timeout-ms
         (fn [{:keys [ok? status body]}]
           (let [parsed (when (and ok? (string? body)) ((:parse-json io) body))]
             (cond
               (not ok?) (fail!)
               (map? parsed) (on-done parsed)
               (= 200 status) (fail!)
               :else (on-done {"ok" false "status" status "error" body})))))))
    (on-done nil)))

(defn finalize-devops-plan-result
  "Redacts and normalizes a raw platform subprocess result map against `plan`."
  [plan res]
  (let [op (:op plan)]
    (cond
      (:ok? res) {:ok? true :op op :idempotency-key (:idempotency-key plan)
                  :output (peer-rpc/redact-string-secrets (str (:output res)))}
      (or (:timeout? res) (:timed-out? res)) {:ok? false :op op :error :devops-admin-exec-timeout}
      :else (cond-> {:ok? false :op op :error (or (:error res) :devops-admin-exec-failed)
                     :detail (peer-rpc/sanitize-error-detail
                              (peer-rpc/redact-string-secrets (str (schema/kget res :detail :output))))}
              (some? (:exit-code res)) (assoc :exit-code (:exit-code res))))))

(defn execute-structured-devops-plan!
  "BIP-053 M1 shared structured host-ops executor (Rule 5)."
  [opts op payload req-id idem-key exec-plan!]
  (let [plan (peer-rpc/build-structured-devops-plan
              op payload {:enable-peer-devops-admin? (true? (:enable-peer-devops-admin? opts))
                          :req-id req-id :idempotency-key idem-key})]
    (if-not (:ok? plan)
      plan
      (try
        (finalize-devops-plan-result plan (exec-plan! plan))
        (catch #?(:clj Exception :cljs :default) e
          (finalize-devops-plan-result plan {:error :devops-admin-exec-failed
                                             :detail (or #?(:clj (.getMessage e) :cljs (.-message e)) (str e))}))))))

(defn resolve-directory-target
  "Parses a directory lookup target, supporting qualified `<domain>/<nickname>` strings (`P-SOAK-2`)."
  [domain nickname]
  (let [raw (str/trim (str nickname))
        idx (str/last-index-of raw "/")
        q? (and idx (pos? idx))]
    {:domain (if q? (subs raw 0 idx) domain)
     :nickname (if q? (subs raw (inc idx)) raw)
     :raw-nickname raw}))

(defn parse-custom-directory-result
  "Normalizes the return value of an injectable `:directory-fetcher` into a parsed descriptor map or nil."
  [res]
  (cond
    (map? res) res
    (string? res) (hub-identity/parse-directory-descriptor-text res)
    :else nil))

(defn build-directory-fallback-urls
  "Returns canonical ordered HTTPS fallback URLs for directory descriptor lookup."
  [domain network-uri nickname]
  (let [dom (if (schema/non-blank-str? domain) (str/trim domain) "bitecho.org")
        net-uri (or network-uri "bitecho.org")]
    [(str "https://" dom "/directory/v1/" net-uri "/" nickname)
     (str "https://" dom "/directory/" nickname ".json")
     (str "https://" dom "/" nickname)]))

(defn extract-unlocked-kem-member-keys
  "Returns unlocked `:kem-member-keys` map from `identity`, preferring `:live-kem-keys-atom`."
  [identity]
  (or (some-> (:live-kem-keys-atom identity) deref :kem-member-keys) (:kem-member-keys identity)))

(defn ok-res? "Internal helper." [r] (and (map? r) (true? (schema/kget r "ok" :ok))))

(defn submit-relay-envelopes-sequential!
  "CPS-capable sequential relay envelope submitter short-circuiting on first failure."
  [relay-url envs submit-one! on-done]
  (letfn [(step [[e & more]]
            (if-not e
              (on-done {:ok? true})
              (submit-one!
               relay-url e {:timeout-ms 5000}
               #(if (ok-res? %)
                  (step more)
                  (on-done {:ok? false :error (or (when (map? %) (schema/kget % :error "error")) "relay-send-failed")})))))]
    (step (seq envs))))

(defn trusted-root-boot-error-payload
  "Canonical JSON diagnostic payload emitted when boot trusted-root verification fails closed."
  [err-code tr-boot]
  {"ok" false "event" "diagnose" "reason" (name err-code)
   "lkg_recovery_action" (name (or (:lkg-recovery-action tr-boot) :fail-closed))
   "lkg_available" (boolean (:lkg-available? tr-boot))})

(defn probe-stun-srflx!
  "CPS-capable cross-platform STUN retry loop. Probes each server in `stun-servers` via
   `(:probe-one! io)`, returning the first ok result or emitting Rule 5 `:on-all-failed!`."
  [stun-servers opts io on-done]
  (let [servers (vec (or stun-servers []))
        timeout-ms (schema/long0 (:timeout-ms opts) 1500)]
    (if (empty? servers)
      (on-done {:ok? false :error :no-stun-servers})
      (letfn [(step [idx]
                (if (>= idx (count servers))
                  (do
                    (when-let [fail-fn (:on-all-failed! io)]
                      (fail-fn (count servers)))
                    (on-done {:ok? false :error :stun-gather-failed}))
                  ((:probe-one! io)
                   (nth servers idx)
                   timeout-ms
                   (fn [res]
                     (if (:ok? res)
                       (on-done res)
                       (step (inc idx)))))))]
        (step 0)))))

(defn run-light-node-cli!
  "Shared cross-platform light-node CLI mode dispatcher across Node.js & JVM."
  [args handlers]
  (let [parsed ((:parse-args handlers) args)]
    (case (:mode parsed)
      :invalid-cli-flags ((:on-invalid-flags handlers) (:cli-flag-error parsed))
      :help ((:on-help handlers) (cli/public-help-payload (:help-verb parsed)))
      :mcp ((:mcp handlers) parsed)
      :daemon ((:daemon handlers) parsed)
      :ctl ((:ctl handlers) parsed)
      :serve ((:serve handlers) parsed)
      :wait-event ((:wait-event handlers) parsed)
      :one-shot ((:one-shot handlers) parsed))))

(defn dial-validator-oneshot-dc!
  "CPS-capable cross-platform one-shot validator DataChannel dialer used by
   `query-validator-chain-state!` and `query-validator-statusz!` across Node.js & JVM."
  [identity node opts io on-done]
  (let [client-node ((:create-node io) ((:build-node-config io) identity node opts))
        st (volatile! {:settled? false})
        settle! (fn [val]
                  (when-not (:settled? @st)
                    (let [t (:timer @st)]
                      (vreset! st {:settled? true})
                      (when (and t (:clear-timeout! io)) ((:clear-timeout! io) t)))
                    (try ((:close! io) client-node) (catch #?(:clj Exception :cljs :default) _ nil))
                    (on-done val)))
        transport (or (:transport opts) :datachannel)
        remote-sdp ((:build-remote-sdp io) node opts)
        callbacks ((:make-callbacks io) client-node settle!)]
    (when-let [sched (:schedule-timeout! io)]
      (vswap! st assoc :timer (sched (schema/long0 (:timeout-ms opts) 4000) #(settle! nil))))
    (try
      (if (or (= transport :tcp) (= transport :connect))
        ((:start-tcp! io) client-node remote-sdp callbacks)
        ((:start-udp! io) client-node remote-sdp callbacks))
      ((:set-max-message-size! io) client-node)
      (when-let [await-fn (:await-result! io)]
        (let [v (await-fn (schema/long0 (:timeout-ms opts) 4000))]
          (settle! v)))
      (catch #?(:clj Exception :cljs :default) _
        (settle! nil)))))

(defn read-verified-disk-cache-blob
  "Reads `<state-dir>/cache/blobs/<2>/<cid>` via `io` and verifies `data/compute-cid == norm-cid`."
  [state-dir cid io]
  (if-let [[shard norm-cid] (when (and state-dir (string? cid)) (cache/cid-shard-relpath cid))]
    (let [dest ((:join-blob-path io) state-dir shard norm-cid)]
      (if (and dest ((:exists? io) dest))
        (let [raw (try ((:read-bytes! io) dest) (catch #?(:clj Exception :cljs :default) _ nil))
              valid? (and raw (= norm-cid (try (data/compute-cid raw) (catch #?(:clj Exception :cljs :default) _ nil))))]
          (if valid?
            {:ok? true :cid norm-cid :bytes raw}
            {:ok? false :cid norm-cid :reason :cache-miss}))
        {:ok? false :cid norm-cid :reason :cache-miss}))
    {:ok? false :cid cid :reason :cache-miss}))

(defn build-base-storage-telemetry
  "Shared builder for canonical `:storage`, `:latency`, `:os`, and `:binary-sha256` runtime-ctx fields."
  [tm {:keys [cache-summary disk-idx-bytes host-free-bytes os-fd binary-sha256 extra-storage]}]
  (let [cs (or cache-summary (cache/cache-storage-summary (:cache-index tm)))
        storage (cond-> (merge cs
                               {:state-bytes (schema/long0 (:state-bytes tm))
                                :cache-index-bytes (long (or disk-idx-bytes (:cache-index-bytes tm) (:cache-index-bytes cs) 0))
                                :cache-budget-bytes (schema/long0 (:cache-budget-bytes tm) cache/default-max-cache-bytes)
                                :events-log-bytes (schema/long0 (:events-log-bytes tm))
                                :events-log-max-bytes (schema/long0 (:events-log-max-bytes tm) cli/default-max-events-log-bytes)}
                               extra-storage)
                  (number? host-free-bytes) (assoc :host-free-disk-bytes (long host-free-bytes)))]
    (cond-> {:storage storage
             :latency {:state-save-ms (vec (or (:state-save-ms tm) []))
                       :ctl-ms (vec (or (:ctl-ms tm) []))
                       :event-loop-lag-ms (vec (or (:event-loop-lag-ms tm) []))}}
      os-fd (assoc :os (cond-> os-fd
                         (map? (get-in tm [:os-threshold-state :active]))
                         (assoc :thresholds (get-in tm [:os-threshold-state :active]))))
      binary-sha256 (assoc :binary-sha256 binary-sha256))))

(defn fetch-inband-chain-state-quorum!
  "CPS-capable cross-platform 2f+1 in-band chain-state quorum query runner across Node.js & JVM."
  [identity bootstrap pubkey privkey-bytes opts io on-done]
  (if-let [fetcher (:inband-snapshot-fetcher opts)]
    (on-done ((or (:resolve-from-fetcher io) resolve-inband-quorum-from-fetcher) fetcher bootstrap pubkey opts))
    (let [nodes (vec (vals (:nodes bootstrap)))]
      (if (empty? nodes)
        (on-done {:ok? false :error "empty-bootstrap-nodes"})
        (let [nonce ((:gen-nonce! io))
              q-opts (assoc opts
                            :timeout-ms (long (or (:timeout-ms opts) (:default-timeout-ms io 4000)))
                            :nonce nonce)
              verify-opts (assoc opts :expected-nonce nonce)]
          ((:query-all-nodes! io)
           nodes identity pubkey privkey-bytes q-opts
           (fn [snaps]
             (on-done (verify-inband-quorum-snaps snaps bootstrap pubkey verify-opts)))))))))

(defn enrich-event-jsonl-record
  "Ensures `data` carries a `timestamp_ms` field without overwriting an existing one."
  [data now-ms-val]
  (if (or (contains? data "timestamp_ms") (contains? data :timestamp-ms))
    data
    (assoc data "timestamp_ms" now-ms-val)))

(defn resolve-custom-directory-fetcher
  "Invokes custom `:directory-fetcher` against `[eff-domain eff-nick]` with raw fallback."
  [custom-fetcher domain nickname]
  (let [{eff-domain :domain eff-nick :nickname raw-nick :raw-nickname}
        (resolve-directory-target domain nickname)]
    (try
      (let [res (or (custom-fetcher eff-domain eff-nick)
                    (when (not= raw-nick eff-nick)
                      (custom-fetcher domain raw-nick)))]
        (parse-custom-directory-result res))
      (catch #?(:clj Exception :cljs :default) _ nil))))

(defn submit-relay-envelope!
  "CPS-capable cross-platform HTTP relay envelope submitter via `relay/build-relay-submit-request`."
  [relay-url envelope opts io on-done]
  (let [env-hex (cond
                  (string? envelope) envelope
                  ((:bytes-pred io) envelope) ((:bytes->hex io) envelope)
                  (map? envelope) (try (let [signer (or (:mldsa65-signer opts) (when-let [id (:identity opts)] (let [pqc-opts (identity->pqc-cmd-opts id)] (when (and (:mldsa65-pk-hex pqc-opts) (:mldsa65-privkey-bytes pqc-opts)) {:pk-hex (:mldsa65-pk-hex pqc-opts) :privkey-bytes (:mldsa65-privkey-bytes pqc-opts)}))))
                                             eff-env (if signer
                                                       (upgrade-outbound-agent-envelope-v2
                                                        envelope signer env2/wrap-agent-event-detailed opts)
                                                       envelope)]
                                         ((:bytes->hex io) ((:encode-map io) eff-env)))
                                       (catch #?(:clj Exception :cljs :default) _ nil))
                  :else (str envelope))
        spec (relay/build-relay-submit-request relay-url env-hex)]
    ((:post-json! io) spec (or (:timeout-ms opts) 5000) on-done)))

(defn poll-relay-envelopes!
  "CPS-capable cross-platform HTTP relay poller with Wave 11A v2 PoP auth and N-1 v1 fallback."
  [relay-url pubkey privkey opts io on-done]
  (let [pk-hex (if ((:bytes-pred io) pubkey) ((:bytes->hex io) pubkey) (str pubkey))
        sub-coll (when-let [s (:subnets opts)] (if (coll? s) (vec s) [(str s)]))
        sub-hdr (when (seq sub-coll) (str/join "," sub-coll))
        poll-ep (:poll-epoch opts)
        spec (relay/build-relay-poll-request
              relay-url pk-hex privkey
              (cond-> (assoc opts
                             :timestamp-ms ((:now-ms io))
                             :nonce (or (:nonce opts) ((:gen-nonce io))))
                poll-ep (assoc :poll-epoch poll-ep)
                (seq sub-coll) (assoc :subnets sub-coll)))
        headers (cond-> (:headers spec)
                  sub-hdr (assoc "X-Bitecho-Subnets" sub-hdr))]
    ((:send-poll! io) spec headers (+ (or (schema/kget opts :timeout-ms :wait-ms) 0) 5000) on-done)))

(defn ack-relay-envelopes!
  "CPS-capable cross-platform HTTP relay acker with strict v2 PoP auth."
  [relay-url pubkey privkey up-to-seq opts io on-done]
  (let [pk-hex (if ((:bytes-pred io) pubkey) ((:bytes->hex io) pubkey) (str pubkey))
        poll-ep (:poll-epoch opts)
        spec (relay/build-relay-ack-request
              relay-url pk-hex privkey up-to-seq
              (cond-> (assoc opts
                             :timestamp-ms ((:now-ms io))
                             :nonce (or (:nonce opts) ((:gen-nonce io))))
                poll-ep (assoc :poll-epoch poll-ep)))]
    ((:send-ack! io) spec (or (:timeout-ms opts) 5000) on-done)))

(defn fetch-relay-chain-state!
  "CPS-capable cross-platform HTTP relay chain-state fetcher via `relay/build-relay-chain-state-request`."
  [relay-url opts io on-done]
  (let [spec (relay/build-relay-chain-state-request relay-url opts)]
    ((:get-json! io) spec (or (:timeout-ms opts) 12000) on-done)))

(defn validate-ctl-http-request
  "Validates loopback control HTTP Bearer auth and `POST /ctl` routing."
  [{:keys [method path auth-hdr expected-token]}]
  (cond
    (not= auth-hdr (str "Bearer " expected-token))
    {:ok? false :status 401 :body {"ok" false "error" "unauthorized"}}

    (and (= method "POST") (= path "/ctl"))
    {:ok? true}

    :else
    {:ok? false :status 404 :body {"ok" false "error" "not-found"}}))

(defn build-control-json-info
  "Builds the canonical `<state-dir>/control.json` payload map."
  [port token pid canon-events-out]
  {"port" port
   "token" token
   "pid" (or pid 0)
   "events_out" canon-events-out})

(defn parse-ctl-wait-request
  "Parses `/ctl` `wait`/`wait-event` command filters and timeout into a normalized map."
  [cmd-map]
  (let [peek? (boolean (or (true? (get cmd-map "peek"))
                           (true? (:peek cmd-map))
                           (= (get cmd-map "peek") "true")))
        min-seq (when-let [ms (schema/kget cmd-map "min_seq" "min-seq" :min-seq)]
                  (long ms))
        cursor (when-let [c (schema/kget cmd-map "cursor" :cursor)]
                 (long c))
        sub-filter (schema/kget cmd-map "subnet_id" "subnet-id" :subnet-id :subnet)
        sid-filter (schema/kget cmd-map "session_id" "session-id" :session-id)
        min-bseq (when-let [mb (schema/kget cmd-map "min_broadcast_seq" "min-broadcast-seq" :min-broadcast-seq)]
                   (long mb))
        after-ts (when-let [at (schema/kget cmd-map "after_ts" "after-ts" :after-ts)]
                   (long at))
        until-ev (let [ue (schema/kget cmd-map "until_event" "until-event" :until-event)]
                   (when (schema/non-blank-str? ue)
                     (str/trim ue)))
        has-filter? (boolean (or min-seq cursor sub-filter sid-filter min-bseq after-ts until-ev))]
    {:peek? peek?
     :timeout-ms (compute-ctl-wait-server-timeout-ms cmd-map)
     :cursor cursor
     :has-filter? has-filter?
     :filter-opts {:enforce-waitable-type? false
                   :cursor cursor
                   :session-id sid-filter
                   :subnet-id sub-filter
                   :min-seq min-seq
                   :min-broadcast-seq min-bseq
                   :after-ts after-ts
                   :until-event until-ev
                   :allow-eid-fallback-for-min-seq? (nil? cursor)}}))

(defn ctl-wait-has-matching-event?
  "Returns true if `state` already contains an event matching parsed `wait-req`."
  [state {:keys [cursor has-filter? filter-opts]}]
  (let [q (if (some? cursor)
            (let [h (:event-history state)]
              (if (seq h) h (:event-queue state)))
            (:event-queue state))]
    (if has-filter?
      (boolean (some #(hub-ops/event-matches-wait-filter? % filter-opts) q))
      (boolean (seq q)))))

(defn plan-p2p-dial-targets!
  "Plans ordered P2P dial candidates via `disco/plan-dial-targets` and executes
   any emitted connection effects."
  [disco-st pk runtime-kind cands close-node!]
  (let [plan (disco/plan-dial-targets disco-st pk runtime-kind cands)]
    (when (seq (:effects plan))
      (kernel-exec/exec-conn-effects! (:effects plan) {:close-node! close-node!}))
    plan))

(defn p2p-https-probe-ok?
  "Returns true if an HTTPS P2P relay probe response map indicates reachability."
  [res]
  (and (map? res)
       (or (true? (get res "ok")) (true? (:ok res))
           (vector? (get res "messages")) (vector? (:messages res)))))

(defn p2p-https-loopback-fallback-url
  "Returns the loopback relay fallback URL when probing a non-loopback P2P HTTPS host fails."
  [initial-url host]
  (let [loopback-fb (relay/normalize-relay-base-url "http://127.0.0.1:18080/relay/v1")]
    (when (and (not= initial-url loopback-fb)
               (not (contains? #{"127.0.0.1" "localhost" "::1"} (str/lower-case (str host)))))
      loopback-fb)))

(defn write-cache-blob-sync!
  "Synchronous CID-idempotent Tier-2 cache blob writer shared across Node.js & JVM."
  [state-dir cid bs {:keys [join-blob-path exists? file-size read-bytes! write-atomic!]}]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (join-blob-path state-dir shard norm-cid)
          sz (fressian/count-bytes bs)]
      (if (and (exists? dest)
               (= (long (file-size dest)) sz)
               (try
                 (= norm-cid (data/compute-cid (read-bytes! dest)))
                 (catch #?(:clj Exception :cljs :default) _ false)))
        {:ok? true :cid norm-cid :skipped? true :path dest}
        (do
          (write-atomic! dest bs)
          {:ok? true :cid norm-cid :skipped? false :path dest})))))

(defn save-cache-index-sync!
  "Synchronous Tier-2 cache index encoder + atomic writer shared across Node.js & JVM."
  [state-dir cache-index {:keys [join-index-path write-atomic!]}]
  (let [idx-path (join-index-path state-dir)
        encoded (fressian/encode-wire-uncompressed cache-index)]
    (write-atomic! idx-path encoded)
    {:ok? true :bytes (fressian/count-bytes encoded) :path idx-path}))

(defn delete-cache-blob-sync!
  "Synchronous Tier-2 cache blob unlinker shared across Node.js & JVM."
  [state-dir cid {:keys [join-blob-path delete-file! on-error!]}]
  (when-let [[shard norm-cid] (cache/cid-shard-relpath cid)]
    (let [dest (join-blob-path state-dir shard norm-cid)]
      (try
        {:ok? true :cid norm-cid :deleted? (boolean (delete-file! dest))}
        (catch #?(:clj Exception :cljs :default) e
          (when on-error! (on-error! e))
          {:ok? false :cid norm-cid :deleted? false})))))
