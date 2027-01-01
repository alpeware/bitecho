(ns bitecho.light-node.conn
  "Shared pure Sans-IO single-authority connection lifecycle reducer (`Rule 4`, `BIP-037` Wave 4 §A4).
   Consumed identically by Node.js (`node_main.cljs`), JVM (`shell/light_node.clj`),
   and browser/sim shells so zero connection state-machine logic is duplicated across shells."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cache.core :as cache]
            [bitecho.cap.datalog :as cap-dl]
            [bitecho.cap.witness :as witness]
            [bitecho.config :as config]
            [bitecho.config.flags :as flags]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.light-node.cli :as cli]
            [bitecho.schema :as schema]
            [bitecho.sync.core :as sync-core]
            [bitecho.vcs.checkout :as vcs-checkout]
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
             (update :ignored-stale (fnil inc 0))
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
  (let [rem-ms (schema/long0 remaining-ms)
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
                         (on-done (hub-common/fx-res
                                   st'
                                   {:reply (merge {"ok" false "mode" "mode-b" "error" err-str} extra-resp)
                                    :extra [(merge {:fx/type :fx/diagnose :reason diag-k} extra-diag)]}))))]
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
                       eff-anchors (or opt-anchors st-anchors witness/bundled-trusted-root-manifest)
                       eff-dig (or (:expected-trust-root-digest opts)
                                   (:expected-trust-root-digest st)
                                   (when (and (nil? opt-anchors) (nil? st-anchors))
                                     witness/bundled-trusted-root-digest)
                                   (:manifest/sha256 eff-anchors))
                       eff-qc (or (:chain-state-qc opts) (schema/kget-some st :chain-state-qc :last-verified-chain-state-qc))
                       eff-gen (long (or (:release-generation opts)
                                         (get-in st [:mode-b-floors :release-generation])
                                         (:release-generation eff-anchors)
                                         1))
                       v-opts (cond-> {:local-clock-ms (long (or (:local-clock-ms opts) #?(:clj (System/currentTimeMillis) :cljs (.now js/Date))))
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
                                    (seq extra-resp)
                                    (hub-common/update-fx-res (:state res) {:reply (merge (hub-common/fx-reply res) extra-resp)})))))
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
                    start-bytes (schema/long0 init-bytes)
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
                                         :now-ms (long (or (:now-ms write-spec) (:now-ms cmd-map) (get cmd-map "now_ms") #?(:clj (System/currentTimeMillis) :cljs (.now js/Date)))))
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
                            resp0 (hub-common/fx-reply cmd-res)
                            resp1 (if (= op :vcs/fetch)
                                    (assoc resp0
                                           "fetched_blobs" (+ (if (= :fetched source) 1 0) (long (:fetched-blobs e-res)))
                                           "cached_blobs" (+ (if (= :cached source) 1 0) (long (:cached-blobs e-res)))
                                           "unique_blobs" (+ 1 (count entry-items)))
                                    resp0)
                            next-diags (get-in cmd-res [:state :diagnostics])
                            clean-st (prune-if-disk (cond-> st0 next-diags (assoc :diagnostics next-diags)))]
                        (reset! state-atom clean-st)
                        (on-done (hub-common/update-fx-res cmd-res clean-st {:reply resp1}))))))))))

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
           step-atom-pair! send-routed! p2p-peers-atom ingress-peers-atom save-state-async!]}]
  (fn [cmd-map]
    (let [skey (or (:privkey-bytes identity) (:key-provider identity))
          r (step-atom-pair!
             state-atom
             (fn [st]
               (let [res (handle-cmd-fn st cmd-map skey (build-cmd-opts-fn st identity opts))]
                 [(:state res) (assoc res :effects (vec (:effects res)))])))]
      (when r
        (when-let [envs (seq (hub-common/fx-envelopes r))]
          (send-routed! envs (:send-fn @conn-atom) p2p-peers-atom ingress-peers-atom state-atom skey))
        (when state-file
          (try (save-state-async! state-file @state-atom)
               (catch #?(:clj Exception :cljs :default) _ nil)))))))
