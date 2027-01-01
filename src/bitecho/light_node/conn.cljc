(ns bitecho.light-node.conn
  "Shared pure Sans-IO single-authority connection lifecycle reducer (`Rule 4`, `BIP-037` Wave 4 §A4).
   Consumed identically by Node.js (`node_main.cljs`), JVM (`shell/light_node.clj`),
   and browser/sim shells so zero connection state-machine logic is duplicated across shells."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.config.flags :as flags]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as rpc]
            [bitecho.util.platform :as platform]
            [bitecho.vcs.patch :as vcs-patch]
            [clojure.string :as str]
            [datachannel.mdns :as mdns]))

(defn init-conn-state
  "Initializes the pure single-authority connection lifecycle state map."
  []
  {:generation 0
   :phase :down
   :ok? false
   :channel-id nil
   :send-fn nil
   :node nil
   :error nil
   :last-error nil
   :dropped 0
   :ignored-stale 0
   :consecutive-send-failures 0
   :validator-id nil
   :validator-cursor 0
   :failover-count 0
   :disco (disco/init-disco-state)
   :diagnostics []})

(defn push-diagnostic
  "Appends a bounded diagnostic effect (max 64) to `conn`."
  [conn eff]
  (-> conn
      (assoc :last-diagnostic eff)
      (update :diagnostics (fn [ds] (vec (take-last 64 (conj (vec ds) eff)))))))

(defn transition-conn
  "Pure reducer transitioning connection lifecycle state and returning `[new-conn effects]`.
   Phases: `:down`, `:dialing`, `:open`, `:closing`, `:failed`.
   Ignores stale generation callbacks (`< (:generation event) (:generation conn)`) without mutating
   connection phase, liveness, or active resources, incrementing only `:ignored-stale`."
  [conn event]
  (let [conn (merge (init-conn-state) conn)]
    (if (and (contains? event :generation)
             (some? (:generation event))
             (< (:generation event) (:generation conn 0)))
      (let [eff {:fx/type :fx/diagnose :code :ignore-stale :severity :info :generation (:generation event)}]
        [(-> conn
             (update :ignored-stale schema/inc0)
             (push-diagnostic eff))
         [eff]])
      (case (:type event)
        :dial-started
        (let [next-gen (long (or (:generation event) (inc (:generation conn 0))))
              node-to-close (:node conn)
              effects (if node-to-close
                        [{:fx/type :fx/stream :op :close :target :node :node node-to-close :generation (:generation conn 0)}]
                        [])
              new-conn (assoc conn
                              :generation next-gen
                              :phase :dialing
                              :ok? false
                              :channel-id nil
                              :send-fn nil
                              :node nil
                              :error nil)]
          [new-conn effects])

        :dial-ok
        (let [node-to-close (:node conn)
              target-gen (long (or (:generation event) (:generation conn 0)))
              failed-nodes (vec (or (:failed-nodes event) []))
              failover-attempts (long (or (:failover-attempts event) (count failed-nodes)))
              failed-drop-count (long (count failed-nodes))
              diag-effects (mapv (fn [fn-info]
                                   {:fx/type :fx/diagnose
                                    :reason :dial-failover
                                    :validator-id (:validator-id fn-info)
                                    :error (or (:error fn-info) "listener-disabled")})
                                 failed-nodes)
              effects (cond-> (if (and node-to-close (not= node-to-close (:node event)))
                                [{:fx/type :fx/stream :op :close :target :node :node node-to-close :generation (:generation conn 0)}]
                                [])
                        (seq diag-effects) (into diag-effects))
              new-conn (-> (assoc conn
                                  :generation target-gen
                                  :phase :open
                                  :ok? true
                                  :channel-id (:channel-id event)
                                  :send-fn (:send-fn event)
                                  :node (:node event)
                                  :validator-id (:validator-id event)
                                  :transport (:transport event)
                                  :failover-count (+ (:failover-count conn 0) failover-attempts)
                                  :dropped (+ (:dropped conn 0) failed-drop-count)
                                  :consecutive-send-failures 0
                                  :error nil)
                           (as-> c (reduce push-diagnostic c diag-effects)))]
          [new-conn effects])

        :dial-failed
        (let [err (or (:error event) "listener-disabled")
              node-to-close (or (:node event) (:node conn))
              diag-eff {:fx/type :fx/diagnose :reason :dial-failed :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close :target :node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err
                                  :dropped (inc (:dropped conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :on-close
        (let [err (or (:error event) "connection-closed")
              node-to-close (:node conn)
              diag-eff {:fx/type :fx/diagnose :reason :on-close :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close :target :node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err)
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :encode-failed
        (let [err (or (:error event) "encode-failed")
              diag-eff {:fx/type :fx/diagnose :reason :encode-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (:dropped conn 0))
                                  :consecutive-send-failures (inc (:consecutive-send-failures conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :send-rejected
        (let [err (or (:error event) "send-rejected")
              diag-eff (cond-> {:fx/type :fx/diagnose
                                :reason :send-rejected
                                :error err}
                         (some? (:status event)) (assoc :status (:status event)))
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :send-failed
        (let [err (or (:error event) "send-failed")
              node-to-close (:node conn)
              diag-eff {:fx/type :fx/diagnose :reason :send-failed :error err}
              effects (cond-> []
                        node-to-close (conj {:fx/type :fx/stream :op :close :target :node :node node-to-close :generation (:generation conn 0)})
                        true (conj diag-eff))
              new-conn (-> conn
                           (assoc :phase :failed
                                  :ok? false
                                  :channel-id nil
                                  :send-fn nil
                                  :node nil
                                  :validator-id nil
                                  :validator-cursor (inc (:validator-cursor conn 0))
                                  :error err
                                  :last-error err
                                  :dropped (inc (:dropped conn 0))
                                  :consecutive-send-failures (inc (:consecutive-send-failures conn 0)))
                           (push-diagnostic diag-eff))]
          [new-conn effects])

        :persist-failed
        (let [err (or (:error event) "persist-failed")
              diag-eff {:fx/type :fx/diagnose :reason :persist-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :legacy-nippy-snapshot-rejected
        (let [err (or (:error event) "legacy-nippy-snapshot-rejected")
              diag-eff {:fx/type :fx/diagnose :reason :legacy-nippy-snapshot-rejected :error err}
              new-conn (-> conn
                           (assoc :last-error err
                                  :dropped (inc (long (:dropped conn 0))))
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :auto-sync-failed
        (let [err (or (:error event) "auto-sync-failed")
              diag-eff {:fx/type :fx/diagnose :reason :auto-sync-failed :error err}
              new-conn (-> conn
                           (assoc :last-error err)
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :finalized-epoch-stalled
        (let [diag-eff (or (:diagnose event)
                           {:fx/type :fx/diagnose
                            :reason :finalized-epoch-stalled
                            :finalized-epoch (:finalized-epoch event)
                            :stall-duration-ms (:stall-duration-ms event)})
              new-conn (-> conn
                           (assoc :last-error "finalized-epoch-stalled")
                           (push-diagnostic diag-eff))]
          [new-conn [diag-eff]])

        :disco/floor-loaded
        (let [[new-disco effs] (disco/transition-disco (:disco conn) (assoc event :type :floor-loaded))
              diag-cnt (count (filter fx/diagnose? effs))
              new-conn (-> conn
                           (assoc :disco new-disco)
                           (cond-> (pos? diag-cnt)
                             (update :dropped (fnil + 0) diag-cnt))
                           (as-> c (reduce push-diagnostic c effs)))]
          [new-conn effs])

        :disco/descriptor-received
        (let [[new-disco effs] (disco/transition-disco (:disco conn) (assoc event :type :descriptor-received))
              diag-cnt (count (filter fx/diagnose? effs))
              last-err (some :reason effs)
              new-conn (-> conn
                           (assoc :disco new-disco)
                           (cond-> last-err (assoc :last-error (name last-err))
                                   (pos? diag-cnt) (update :dropped (fnil + 0) diag-cnt))
                           (as-> c (reduce push-diagnostic c effs)))]
          [new-conn effs])

        :shutdown
        (let [node-to-close (:node conn)
              effects (if node-to-close
                        [{:fx/type :fx/stream :op :close :target :node :node node-to-close :generation (:generation conn 0)}]
                        [])
              new-conn (assoc conn
                              :phase :down
                              :ok? false
                              :channel-id nil
                              :send-fn nil
                              :node nil
                              :error nil)]
          [new-conn effects])

        [conn []]))))

;; =============================================================================
;; Light-Node Runtime Lifecycle, Routing & VCS Helpers (Consolidated from deleted `bitecho.light-node.runtime` in BIP-081 W2)
;; =============================================================================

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
             non-nil (fn [m ks] (into {} (filter (comp some? val)) (select-keys m ks)))
             base-state (or (when loaded-reconciled
                              (cond-> (merge loaded-reconciled
                                             (non-nil identity [:fingerprint :ice-creds :principal-id :sig-alg :kem-keys])
                                             (non-nil opts [:trusted-dac-anchors :kem-keys])
                                             {:crypto-suites (if (seq (:crypto-suites opts)) (vec (:crypto-suites opts)) sealed/default-crypto-suites)})
                                (some? (:autonomous? opts)) (assoc :autonomous? (boolean (:autonomous? opts)))
                                (seq (:nodes bootstrap)) (assoc :bootstrap bootstrap)
                                (:directory-pubkey bootstrap) (assoc :trusted-directory-pubkey (:directory-pubkey bootstrap))
                                (contains? opts :trusted-directory-pubkeys) (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys opts))))
                            (hub-pers/init-light-state
                             identity
                             (cond-> (merge {:bootstrap bootstrap :autonomous? (boolean (:autonomous? opts false))}
                                            (non-nil opts [:subnet-id :subscribe-subnets :trusted-dac-anchors :kem-keys]))
                               (contains? opts :trusted-directory-pubkeys) (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys opts)))))
             initial-state-raw (cond-> (merge base-state
                                              {:max-epoch-skew (long (or (:max-epoch-skew opts) (:max-epoch-skew base-state) 15))}
                                              (non-nil opts [:pin-version :auto-update-pointer :principal-id :sig-alg]))
                                 (contains? bootstrap :economy-enabled?) (assoc :economy-enabled? (boolean (:economy-enabled? bootstrap)))
                                 (:burn-floor bootstrap) (assoc :burn-floor (long (:burn-floor bootstrap)))
                                 (:min-signaling-burn bootstrap) (assoc :min-signaling-burn (long (:min-signaling-burn bootstrap)))
                                 (seq (:trusted-deploy-authorities opts)) (assoc :trusted-deploy-authorities (:trusted-deploy-authorities opts))
                                 (contains? opts :trusted-directory-pubkeys) (assoc :trusted-directory-pubkeys (:trusted-directory-pubkeys opts))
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
                                           (hub-common/fx-stdout-events reconciled-res)))
                                    (keep #(when (and (= :fx/emit (:fx/type %)) (= :event (:op %)) (= :stdout (:topic %))) (:payload %))
                                          (:effects dac-rec)))
                              (hub-common/fx-stdout-events gen-rec))]
         (merge (hub-common/fx-res st {:stdout stdout-evs :extra (hub-common/fx-extras gen-rec)})
                {:ok? true
                 :security-flags-event {"event" "startup-security-flags" "security_flags" sec-echo}
                 :needs-save? (boolean (or (and reconciled-res (:reconciled? reconciled-res)) (seq (:effects dac-rec)) (schema/kget-some gen-rec :cleared? :recorded?)))}))))))

(defn hydrate-mcp-base-state
  "Shared MCP startup base-state hydration for Node.js (`init-mcp-context!`) and JVM (`init-jvm-mcp-context`)."
  [loaded-state identity bootstrap opts]
  (or (:state (hydrate-startup-state loaded-state identity bootstrap opts))
      loaded-state
      (hub-pers/init-light-state
       identity
       (cond-> (merge {:bootstrap bootstrap}
                      (into {} (filter (comp some? val)) (select-keys opts [:subnet-id :principal-id :sig-alg])))
         (contains? opts :require-pqc-identity?) (assoc :require-pqc-identity? (boolean (:require-pqc-identity? opts)))
         (contains? opts :require-pqc?) (assoc :require-pqc? (boolean (:require-pqc? opts)))))))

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
  (let [v (str verb)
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
                 (string? raw-ms) (or (platform/parse-long raw-ms 10) max-ms)
                 :else max-ms)]
    (long (max 0 (min max-ms parsed)))))

(defn plan-mcp-wait-poll
  "Pure planner for bounded standalone MCP `wait` relay polling.
   Given `{:verb :resp :remaining-ms :poll-interval-ms :has-poller? :peek?}`,
   returns `{:continue? bool :delay-ms long :next-remaining-ms long}`."
  [{:keys [verb resp remaining-ms poll-interval-ms has-poller? peek?]}]
  (let [rem-ms (schema/long0 remaining-ms)
        interval (long (max 1 (or poll-interval-ms default-mcp-wait-poll-interval-ms)))
        events (when (map? resp) (schema/kget-some resp "events" :events))
        waiting? (and (map? resp)
                      (true? (schema/kget-some resp "ok" :ok))
                      (or (true? (schema/kget-some resp "park" :park))
                          (true? (schema/kget-some resp "timeout" :timeout))))
        continue? (boolean (and (= "wait" (str verb))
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

;; =============================================================================
;; 4. Auto-Sync Event Builder (`run-auto-sync-tick!`)
;; =============================================================================

(defn apply-auto-sync-fetch-ok
  "Pure transition for a successful auto-sync tick (`run-auto-sync-tick!`).
   Returns `{:sync-state sync-st' :state state' :effects effs :finalized-epoch fin-ep}`."
  [sync-st state res cur-gen now-ms]
  (let [fin-ep (long (or (get-in state [:account :finalized-epoch]) (:epoch state) 0))
        bal (schema/long0 (get-in state [:account :balance]))
        spend (long (or (get-in state [:account :spendable]) bal 0))
        [sync-st' effs] (sync-core/step-auto-sync sync-st
                                                  {:type :fetch-ok
                                                   :generation cur-gen
                                                   :network-generation (schema/long0 (:network-generation state) 1)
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
                 (-> (update-in [:diagnostics :auto-sync-stalled] schema/inc0)
                     (update-in [:diagnostics :finalized-epoch-stalled] schema/inc0)))]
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
  (schema/long0 (schema/kget-some cmd-map "wait_open_ms" "wait-open-ms" :wait-open-ms :wait_open_ms)))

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
  (let [envs (hub-common/fx-envelopes res)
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
  "Builds the failed transport channel descriptors for `status-core/route-control-plane-envelope`."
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
      (assoc (or (hub-common/fx-reply res) {"ok" false})
             "ok" false
             "queued" true
             "mesh_submitted" false
             "transport_error" err
             "error" err)
      (assoc (or (hub-common/fx-reply res) {"ok" true})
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
   :p2p-peers-targeted (schema/long0 p2p-peers-targeted)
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

(defn- rt-try-nil [f]
  (platform/safe-try #(f)))

(defn remote-mode-b-datalog-query?
  "Returns true iff the command invokes `datalog-query` (or `query` with `--datalog`/`--query`),
   explicitly requests remote execution (`--sync`), and is NOT `--local-only`."
  [eff-domain-verb cmd-map]
  (let [v (str eff-domain-verb)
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
                                  (update-in acc [:diagnostics r] schema/inc0)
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
         :detail {:message (schema/err-msg e)}}))))

(defn sanitize-http-rpc-error
  "Pure helper normalizing an untrusted HTTP/RPC error token to a bounded lowercase
   keyword (`<= 64` chars, `[a-z0-9_/-]`, stripping any leading `:`). Returns `nil`
   for oversized, malformed, or non-nameable values to prevent unbounded keyword
   interning and downstream `(name ...)` throws (Axiom/Lumen/Prism L1/L2)."
  [raw-err]
  (cond
    (keyword? raw-err)
    (let [s (str/lower-case (name raw-err))]
      (when (and (<= 1 (count s) 64)
                 (re-matches #"^[a-z0-9][a-z0-9_/-]{0,63}$" s))
        raw-err))

    (string? raw-err)
    (let [trimmed (str/trim raw-err)
          stripped (if (str/starts-with? trimmed ":")
                     (subs trimmed 1)
                     trimmed)
          s (str/lower-case stripped)]
      (when (and (<= 1 (count s) 64)
                 (re-matches #"^[a-z0-9][a-z0-9_/-]{0,63}$" s))
        (keyword s)))

    :else nil))

(defn sanitize-http-rpc-detail
  "Pure helper bounding untrusted HTTP/RPC `:detail` payloads to scalar strings
   `<= 256` chars (Axiom/Lumen L2)."
  [detail]
  (cond
    (string? detail)
    (let [s (str/trim detail)]
      (when (pos? (count s))
        (if (> (count s) 256)
          (subs s 0 256)
          s)))

    (keyword? detail)
    (sanitize-http-rpc-detail (name detail))

    (number? detail)
    (str detail)

    :else nil))

(defn- extract-http-rpc-error
  "Pure helper extracting structured `:rpc-error`, `:rpc-res`, and `:detail` from a
   non-2xx `/relay/v1/send` response `body-map` so callers surface semantic refusals
   (e.g. HTTP 400 `:unauthorized-pointer-path`) instead of opaque `:http-rpc-non-2xx`."
  [body-map]
  (when (map? body-map)
    (let [res-hex (schema/kget body-map "rpc_res_hex" :rpc_res_hex)
          decoded (when (schema/non-blank-str? res-hex)
                    (platform/safe-try #(when-let [raw-bytes (fressian/hex->bytes res-hex)]
                                          (rpc/decode-rpc-res-wire raw-bytes))))
          valid-res (when (and (map? decoded) (:ok? (rpc/validate-rpc-res decoded)))
                      decoded)
          raw-err (or (:error valid-res) (schema/kget body-map "error" :error "rpc_error" :rpc_error))
          norm-err (sanitize-http-rpc-error raw-err)
          detail (sanitize-http-rpc-detail (schema/kget body-map "detail" :detail))]
      (cond-> {}
        (some? norm-err) (assoc :rpc-error norm-err)
        (some? detail) (assoc :detail detail)
        (some? valid-res) (assoc :rpc-res valid-res)))))

(defn decode-http-rpc-response
  "Pure cross-platform decoder for `POST /relay/v1/send` JSON responses carrying
   binary Fressian `rpc_res_hex` or JSON `:rpc-res` fields. Fails closed on
   transport errors, non-2xx HTTP status, corrupt hex/Fressian, or invalid `:rpc-res`,
   preserving structured `:rpc-error`/`:detail`/`:rpc-res` on non-2xx responses."
  [{:keys [status body-map error]}]
  (cond
    error
    {:ok? false :error :http-rpc-transport-error :detail error}

    (and (number? status) (not (<= 200 status 299)))
    (let [{:keys [rpc-error rpc-res detail]} (extract-http-rpc-error body-map)]
      (cond-> {:ok? false :error :http-rpc-non-2xx :status status}
        (some? rpc-error) (assoc :rpc-error rpc-error)
        (some? detail) (assoc :detail detail)
        (some? rpc-res) (assoc :rpc-res rpc-res)))

    (not (map? body-map))
    {:ok? false :error :invalid-http-rpc-json}

    :else
    (let [res-hex (schema/kget body-map "rpc_res_hex" :rpc_res_hex)
          decoded (when (schema/non-blank-str? res-hex)
                    (platform/safe-try #(when-let [raw-bytes (fressian/hex->bytes res-hex)]
                                          (rpc/decode-rpc-res-wire raw-bytes))))]
      (cond
        (and (map? decoded) (:ok? (rpc/validate-rpc-res decoded)))
        {:ok? true :rpc-res decoded}

        (some? res-hex)
        {:ok? false :error :invalid-http-rpc-fressian}

        :else
        (let [norm (rpc/json-map->rpc-res body-map)]
          (if (:ok? norm)
            {:ok? true :rpc-res (:res norm)}
            {:ok? false :error :invalid-http-rpc-res}))))))

(defn split-bytes-into-rpc-chunks
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3: Purely slices `raw-bytes` into stateless
   content-addressed chunks each `<= rpc/max-blob-chunk-bytes` (192 KiB / 196,608 B).
   Returns a vector of `{:index i :cid <64-hex-sha256> :bytes <slice> :size-bytes n}`."
  ([raw-bytes]
   (split-bytes-into-rpc-chunks raw-bytes rpc/max-blob-chunk-bytes))
  ([raw-bytes max-chunk-bytes]
   (let [total (fressian/count-bytes raw-bytes)
         step (long (min rpc/max-blob-chunk-bytes (max 1 (schema/long0 max-chunk-bytes rpc/max-blob-chunk-bytes))))]
     (if (zero? total)
       []
       (loop [off 0 idx 0 acc []]
         (if (< off total)
           (let [end (min total (+ off step))
                 chunk (fressian/slice-bytes raw-bytes off end)
                 cid (crypto/sha256-hex chunk)]
             (recur end (inc idx) (conj acc {:index idx
                                             :cid cid
                                             :bytes chunk
                                             :size-bytes (fressian/count-bytes chunk)})))
           acc))))))

(defn conn-event->shell-lifecycle-event
  "Maps a shell connection transition event onto a canonical `runtime-adapter`
   lifecycle event (or `nil` if non-lifecycle). Never backfills `:generation`."
  [_ ev]
  (let [wg #(if (contains? ev :generation) (assoc % :generation (:generation ev)) %)]
    (case (schema/kget ev :type :op)
      (:dial-start :dial-started :connect-start :connect) {:op :dial-start}
      (:reconnect :reconnect-start) {:op :reconnect}
      (:dial-open :dial-ok :connected :open :dc-open) (wg {:op :dial-open})
      (:dial-fail :connect-failed :dial-failed) (wg {:op :dial-fail :error (or (:error ev) :dial-failed)})
      (:close :closed :on-close :shutdown :disconnect :dc-close) (wg {:op :close :reason (schema/kget ev :reason :error)})
      :persist-start {:op :persist-start :req-id (:req-id ev)}
      :persist-ack (wg {:op :persist-ack :req-id (:req-id ev)})
      (:persist-fail :persist-failed) (wg {:op :persist-fail :req-id (:req-id ev) :error (or (:error ev) :persist-failed)})
      nil)))

(defn merge-state-delta
  "Pure 3-way state-delta merge applying `base -> target` changes onto `live-st`
   without clobbering concurrent updates to unrelated keys or `:diagnostics`."
  [live-st base target]
  (if (and (map? live-st) (map? target))
    (let [b (if (map? base) base {})]
      (reduce #(if (contains? target %2) %1 (dissoc %1 %2))
              (reduce-kv
               (fn [acc k v]
                 (let [bv (get b k)]
                   (cond
                     (= v bv) acc
                     (and (= k :diagnostics) (map? v))
                     (assoc acc :diagnostics
                            (reduce-kv (fn [d dk dv]
                                         (let [bdv (get bv dk)]
                                           (cond
                                             (= dv bdv) d
                                             (and (number? dv) (number? (or bdv 0)))
                                             (assoc d dk (+ (schema/long0 (get d dk)) (- (long dv) (schema/long0 bdv))))
                                             :else (assoc d dk dv))))
                                       (or (:diagnostics acc) {}) v))
                     :else (assoc acc k v))))
               live-st target)
              (keys b)))
    (or target live-st)))

(defn parse-cmd-file-chunk
  "Pure cross-platform parser for newly read `--cmd-file` bytes."
  [safe-off read-n last-nl slice-utf8 utf8-byte-len]
  (let [nl-n (if (neg? last-nl) 0 (inc last-nl))
        nl-lines (when (pos? nl-n) (mapcat cli/split-jsonl-commands (str/split-lines (slice-utf8 0 nl-n))))
        tr-text (when (> read-n nl-n) (slice-utf8 nl-n read-n))
        tr-cmds (when (seq tr-text) (cli/split-jsonl-commands tr-text))
        tr-n (if-let [lc (last tr-cmds)]
               (if-let [idx (str/last-index-of tr-text lc)]
                 (utf8-byte-len (subs tr-text 0 (+ idx (count lc))))
                 0)
               0)
        tot (+ nl-n tr-n)]
    (if (zero? tot)
      {:lines [] :next-offset safe-off}
      {:lines (into [] (comp (map str/trim) (remove str/blank?)) (concat nl-lines (when (pos? tr-n) tr-cmds)))
       :next-offset (+ safe-off tot)})))

(declare compute-ctl-wait-server-timeout-ms)

(defn parse-ctl-wait-request
  "Parses `/ctl` `wait`/`wait-event` command filters and timeout into a normalized map."
  [cmd-map]
  (let [gl #(when-let [v (apply schema/kget cmd-map %)] (long v))
        min-seq (gl ["min_seq" "min-seq" :min-seq])
        cursor (gl ["cursor" :cursor])
        sub-filter (schema/kget cmd-map "subnet_id" "subnet-id" :subnet-id :subnet)
        sid-filter (schema/kget cmd-map "session_id" "session-id" :session-id)
        min-bseq (gl ["min_broadcast_seq" "min-broadcast-seq" :min-broadcast-seq])
        after-ts (gl ["after_ts" "after-ts" :after-ts])
        until-ev (when-let [ue (schema/kget cmd-map "until_event" "until-event" :until-event)]
                   (when (schema/non-blank-str? ue) (str/trim ue)))]
    {:peek? (boolean (or (true? (get cmd-map "peek")) (true? (:peek cmd-map)) (= (get cmd-map "peek") "true")))
     :timeout-ms (compute-ctl-wait-server-timeout-ms cmd-map)
     :cursor cursor
     :has-filter? (boolean (or min-seq cursor sub-filter sid-filter min-bseq after-ts until-ev))
     :filter-opts {:enforce-waitable-type? false :cursor cursor :session-id sid-filter :subnet-id sub-filter
                   :min-seq min-seq :min-broadcast-seq min-bseq :after-ts after-ts :until-event until-ev
                   :allow-eid-fallback-for-min-seq? (nil? cursor)}}))

(defn storage-rpc-payment-or-enforce-error?
  "Returns true when a Storage-RPC failure map represents HTTP 402/429, a decoded
   Storage-RPC `:rpc-res` 4xx refusal (400/402/403/409/413/422/429), a cancelled/failed
   async signer (`:storage-rpc-async-sign-failed`), or a canonical payment / Spend-DAC /
   rate-limit / enforcement / storage-pointer semantic refusal (e.g.
   `:unauthorized-pointer-path`, `:pointer-seq-stale`, `:rate-limited`) that callers must
   fail closed on rather than masking behind a legacy HTTP 402 upload fallback."
  [rpc-res]
  (let [status (:status rpc-res)
        err (:error rpc-res)
        rpc-err (:rpc-error rpc-res)
        has-decoded-rpc-res? (map? (:rpc-res rpc-res))
        storage-semantic-errors #{:payment-required
                                  :storage-rpc-enforcement-required
                                  :spend-dac-denied
                                  :voucher-required
                                  :voucher-missing
                                  :voucher-expired
                                  :voucher-exhausted
                                  :voucher-replay
                                  :voucher-invalid
                                  :unauthorized-pointer-path
                                  :unauthorized-namespace
                                  :pointer-seq-stale
                                  :pointer-authority-mismatch
                                  :invalid-pointer-signature
                                  :invalid-pointer-put
                                  :pointer-put-rejected
                                  :invalid-cid
                                  :cid-mismatch
                                  :blob-too-large
                                  :payload-too-large
                                  :rate-limited
                                  :forbidden}
        direct-refusal-errors (into storage-semantic-errors
                                    [:insufficient-burn :storage-rpc-async-sign-failed])]
    (and (map? rpc-res)
         (false? (:ok? rpc-res))
         (or (contains? #{402 429} status)
             (and has-decoded-rpc-res?
                  (contains? #{400 402 403 409 413 422 429} status))
             (contains? direct-refusal-errors err)
             (contains? storage-semantic-errors rpc-err)))))

(defn pointer-not-found-rpc-res?
  "Returns true when a Storage RPC `:pointer-get` response indicates a clean missing pointer."
  [rpc-res]
  (let [e (:error rpc-res)
        re (:rpc-error rpc-res)]
    (or (contains? #{:not-found :pointer-not-found "not-found" "pointer-not-found"} e)
        (contains? #{:not-found :pointer-not-found "not-found" "pointer-not-found"} re))))

(defn pointer-seq-rpc-semantic-rejection?
  "Returns true when a Storage RPC `:pointer-get` response is an auth/payment/policy rejection."
  [rpc-res]
  (let [e (:error rpc-res)
        re (:rpc-error rpc-res)
        st (:status rpc-res)]
    (or (storage-rpc-payment-or-enforce-error? rpc-res)
        (contains? #{401 402 403} st)
        (contains? #{:unauthorized :forbidden :read-denied :unauthorized-read :payment-required} e)
        (contains? #{:unauthorized :forbidden :read-denied :unauthorized-read :payment-required} re))))

(defn classify-pointer-get-rpc-res
  "Pure classifier for Storage RPC `:pointer-get` responses shared by Node & JVM light nodes."
  [rpc-res eff-sub clean-path]
  (cond
    (:ok? rpc-res)
    (let [v (hub-storage/extract-verified-remote-pointer-seq
             (or (get-in rpc-res [:data :pointer]) (:data rpc-res)) eff-sub clean-path)]
      (if (:ok? v)
        (assoc v :transport (:transport rpc-res))
        {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :error (:error v)
         :detail {:reason "invalid-pointer-signature" :verify-error (:error v) :path clean-path}}))
    (pointer-not-found-rpc-res? rpc-res)
    {:ok? true :seq 0 :found? false :transport (:transport rpc-res)}
    (pointer-seq-rpc-semantic-rejection? rpc-res)
    (let [re (schema/kget rpc-res :rpc-error :error)]
      (cond-> {:ok? false :error-kw :vcs-pointer-seq-lookup-failed :error (or re :rpc-rejected)
               :detail {:reason "rpc-rejected" :error re :path clean-path}}
        (some? (:status rpc-res)) (assoc :status (:status rpc-res))))))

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

(defn- parse-optional-timeout-ms
  [raw]
  (cond
    (and (number? raw) (platform/finite? raw)) (max 0 (long raw))
    (schema/non-blank-str? raw) (when-let [n (platform/parse-long (str/trim raw))] (max 0 (long n)))
    :else nil))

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

(defn should-probe-peer-env2-cap?
  "Wave 34A (Lumen L1): Pure cooldown guard (`0` new atoms) returning `true` iff `peer-id`
   is non-blank, not yet recorded in `[:env2-state :peer-caps]`, and outside the 60s
   negative-probe cooldown window in `[:env2-state :peer-probe-ms]`."
  [state peer-id now-ms]
  (if-let [norm-key (when (schema/non-blank-str? peer-id) (str/replace (schema/lower-trim peer-id) #"/+$" ""))]
    (and (nil? (get-in state [:env2-state :peer-caps norm-key]))
         (let [last-ms (get-in state [:env2-state :peer-probe-ms norm-key])]
           (or (not (number? last-ms))
               (>= (- (long now-ms) (long last-ms)) 60000))))
    false))

(defn ordered-validator-candidates
  "Builds a deterministic, failover-prioritized list of validator candidate nodes."
  [bootstrap-descriptor home-set validator-cursor]
  (let [nodes-map (:nodes bootstrap-descriptor {})
        norm-id (fn nid [x] (cond (keyword? x) x (string? x) (keyword x) (map? x) (nid (schema/kget x :node-id :id :node))))
        home-in-desc (filterv #(contains? nodes-map %) (distinct (keep norm-id home-set)))
        ordered-keys (into home-in-desc (remove (set home-in-desc) (sort-by name (keys nodes-map))))
        cands (mapv #(assoc (get nodes-map %) :node-id %) ordered-keys)]
    (if (empty? cands)
      []
      (let [rot (mod (long (max 0 (or validator-cursor 0))) (count cands))]
        (into (subvec cands rot) (subvec cands 0 rot))))))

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
                  (number? host-free-bytes) (assoc :host-free-disk-bytes (long host-free-bytes)))
        act-thr (get-in tm [:os-threshold-state :active])]
    (cond-> {:storage storage
             :latency {:state-save-ms (vec (:state-save-ms tm)) :ctl-ms (vec (:ctl-ms tm)) :event-loop-lag-ms (vec (:event-loop-lag-ms tm))}}
      os-fd (assoc :os (cond-> os-fd (map? act-thr) (assoc :thresholds act-thr)))
      binary-sha256 (assoc :binary-sha256 binary-sha256))))

(defn finalize-devops-plan-result
  "Redacts and normalizes a raw platform subprocess result map against `plan`."
  [plan res]
  (let [op (:op plan)]
    (cond
      (:ok? res) {:ok? true :op op :idempotency-key (:idempotency-key plan) :output (peer-rpc/redact-string-secrets (str (:output res)))}
      (schema/kget res :timeout? :timed-out?) {:ok? false :op op :error :devops-admin-exec-timeout}
      :else (cond-> {:ok? false :op op :error (or (:error res) :devops-admin-exec-failed)
                     :detail (peer-rpc/sanitize-error-detail (peer-rpc/redact-string-secrets (str (schema/kget res :detail :output))))}
              (some? (:exit-code res)) (assoc :exit-code (:exit-code res))))))

(defn dial-single-node-outcome
  "Normalizes the dial settlement value into the canonical `{:ok? ...}` result map."
  [res client-node channel-id send-fn close-node!]
  (if (or (= res :bad-fingerprint) (= res :timeout) (= res :connect-failed) (not res))
    (do (rt-try-nil #(close-node! client-node))
        {:ok? false :error (if (= res :bad-fingerprint) "bad-fingerprint" "listener-disabled")})
    {:ok? true :node client-node :channel-id channel-id :send-fn send-fn}))
