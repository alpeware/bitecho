(ns bitecho.main
  "CLI entrypoint for Bitecho node."
  (:gen-class)
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.circle :as circle]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.fressian :as fressian]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.rpc.service-gateway :as service-gw]
            [bitecho.shell.acme :as acme-shell]
            [bitecho.shell.agent-sim :as agent-sim]
            [bitecho.shell.dns :as dns-shell]
            [bitecho.shell.driver :as kernel-exec]
            [bitecho.shell.http :as http-shell]
            [bitecho.shell.identity :as identity]
            [bitecho.shell.infra :as infra]
            [bitecho.shell.light-node :as light-node]
            [bitecho.shell.mesh :as mesh]
            [bitecho.shell.smtp :as smtp-shell]
            [bitecho.shell.updater :as updater]
            [bitecho.shell.upnp :as upnp]
            [bitecho.transport.rpc :as transport-rpc]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]))

(def ^{:doc "Canonical top-level CLI subcommands exposed by `bitecho.main`."}
  cli-subcommands
  ["run"
   "infra-node"
   "migrate-infra"
   "print-fingerprint"
   "list-mail"
   "read-mail"
   "delete-mail"
   "print-identity"
   "gen-keypair"
   "validate-config"
   "simulate-agents"
   "fund-agent"
   "light-node"
   "sign-directory-pop"])

(defn- die!
  [msg]
  (binding [*out* *err*] (println msg))
  (System/exit 1))

(defn- load-edn-config-or-exit
  [config-file]
  (let [f (io/file config-file)]
    (when-not (.exists f) (die! (str "Error: config file not found: " config-file)))
    (fressian/read-edn-bounded (slurp f))))

(defn- auto-updater-opts
  [cfg node-id extra]
  (merge {:node-id (name node-id)
          :pointer-url (:auto-update-pointer cfg)
          :poll-interval-ms (:auto-update-interval-ms cfg)
          :pinned-version (:pin-version cfg)
          :force-http? (boolean (:auto-update-force-http? cfg))
          :trusted-deploy-authorities (:trusted-deploy-authorities cfg)
          :crl-url (:deploy-crl-url cfg)
          :state-dir (or (:state-dir cfg) (:data-dir cfg))
          :require-pqc-identity? (:require-pqc-identity? cfg)
          :enforce-deploy-quorum? (:enforce-deploy-quorum? cfg)
          :deploy-channel (:deploy-channel cfg)
          :deploy-grace-until-epoch (:deploy-grace-until-epoch cfg)
          :max-config-seq-floor-jump (:max-config-seq-floor-jump cfg)
          :revoked-deploy-authorities (:revoked-deploy-authorities cfg)
          :min-config-seq-floor (:min-config-seq-floor cfg)}
         extra))

(defn- print-usage
  "Prints CLI usage guide."
  []
  (println (str/join "\n"
                     ["Bitecho Node CLI"
                      "Usage:"
                      "  bitecho run <config.edn>"
                      "  bitecho infra-node <config.edn> [--storage-rpc-enforce] [--storage-rpc-metering-mode shadow|enforce] [--enable-datalog-service-gateway]"
                      "  bitecho migrate-infra <config.edn>"
                      "  bitecho print-fingerprint <config.edn>"
                      "  bitecho list-mail <config.edn>"
                      "  bitecho read-mail <config.edn> [id|latest]"
                      "  bitecho delete-mail <config.edn> [id|latest|all]"
                      "  bitecho print-identity <config.edn>"
                      "  bitecho gen-keypair [output-file.edn]"
                      "  bitecho validate-config <config.edn>"
                      "  bitecho simulate-agents <bootstrap.edn> <keypair.edn> [--agents N] [--messages M] [--burn B]"
                      "  bitecho fund-agent <bootstrap.edn> <keypair.edn> <recipient-pubkey-hex> <amount> [--seq S] [--deps D] [--burn B]"
                      "  bitecho light-node <serve|verb> [options]"
                      "  bitecho sign-directory-pop <dir-identity-dir-or-file> <pop-json-or-file> [issued-epoch] [expires-epoch] [mailbox]"])))

(defn- build-infra-runtime-from-config!
  ([cfg tls-mgr require-secret?]
   (build-infra-runtime-from-config! cfg tls-mgr require-secret? nil nil))
  ([cfg tls-mgr require-secret? val-node]
   (build-infra-runtime-from-config! cfg tls-mgr require-secret? val-node nil))
  ([cfg tls-mgr require-secret? val-node ident]
   (let [state-dir (or (:state-dir cfg) "data/infra")
         node-id (or (:node/id cfg) (:node-id cfg) :ns1)
         node-id (if (keyword? node-id) node-id (keyword (str node-id)))
         ident (or ident (infra/load-or-create-infra-peer-identity! state-dir node-id))
         pub-hex (:pubkey-hex ident)
         priv-bytes (:privkey-bytes ident)
         nodes-map (get-in cfg [:cluster :nodes] {})
         peer-pubs (keep (fn [[_ v]] (:pubkey v)) nodes-map)
         anchors (set (concat [pub-hex] (:trust-anchors cfg) peer-pubs))
         all-nodes (or (:all-nodes cfg)
                       (when (seq nodes-map) (set (keys nodes-map)))
                       #{node-id})
         multi-node? (> (count all-nodes) 1)
         acme-enabled? (boolean (get-in cfg [:acme :enabled?] false))
         acme-thumb (acme-shell/account-keypair-thumbprint! state-dir acme-enabled?)
         policy (or (:policy cfg)
                    (infra/default-infra-policy {:subnet-id (or (:subnet-id cfg) "bitecho.org/infra")
                                                 :trust-anchors anchors
                                                 :cold-pubkey (or (:cold-pubkey cfg)
                                                                  (when-not multi-node? pub-hex))
                                                 :domain-pubkey (:domain-pubkey cfg)
                                                 :acme-thumbprint acme-thumb}))
         rt (infra/start-subnet-runtime! {:state-dir state-dir
                                          :policy policy
                                          :node-id node-id
                                          :default-sender pub-hex
                                          :node-privkey priv-bytes
                                          :peer-identity ident
                                          :all-nodes all-nodes
                                          :heartbeat-ticker? (boolean (get cfg :heartbeat-ticker? true))
                                          :validator-bootstrap (:validator-bootstrap cfg)
                                          :validator-poll-interval-ms (:validator-poll-interval-ms cfg)
                                          :inband-snapshot-fetcher (:inband-snapshot-fetcher cfg)
                                          :epoch-fn (:epoch-fn cfg)
                                          :validator-node val-node
                                          :tls-manager tls-mgr
                                          :tls-secret (:tls-secret cfg)
                                          :tls-secret-file (:tls-secret-file cfg)
                                          :require-tls-secret? require-secret?
                                          :initial-epoch (:initial-epoch cfg)})]
     {:node-id node-id
      :pubkey pub-hex
      :identity ident
      :all-nodes all-nodes
      :runtime rt})))

(defn start-infra-node!
  "Starts a unified `\"bitecho.org/infra\"` edge node stack (`infra` Subnet runtime + `tls-manager`
   + optional co-located validator, 3-node `clj-datachannel` peer mesh, `dns`, `http`, `smtp`, and `acme` shells) from `cfg`.
   Fails fast (`F-B2`) on multi-node configs lacking an explicit shared `:tls-secret` / `:tls-secret-file`."
  [cfg]
  (let [tr-boot (updater/verify-boot-trusted-root! cfg)
        _ (when-not (:ok? tr-boot)
            (throw (ex-info (str "Trusted-root boot verification failed: "
                                 (name (or (:error tr-boot) :trusted-root-manifest-unavailable)))
                            {:error (or (:error tr-boot) :trusted-root-manifest-unavailable)
                             :lkg-recovery-action (:lkg-recovery-action tr-boot)
                             :lkg-available? (:lkg-available? tr-boot)
                             :effects (:effects tr-boot)})))
        state-dir (or (:state-dir cfg) "data/infra")
        node-id (or (:node/id cfg) (:node-id cfg) :ns1)
        node-id (if (keyword? node-id) node-id (keyword (str node-id)))
        ident (infra/load-or-create-infra-peer-identity! state-dir node-id)
        raw-val-cfg (or (:validator cfg) (when (:enable-validator? cfg) {}))
        val-node (when (map? raw-val-cfg)
                   (let [val-cfg (assoc raw-val-cfg
                                        :node/id (or (:node/id raw-val-cfg) (:node-id raw-val-cfg) node-id)
                                        :node-id (or (:node-id raw-val-cfg) (:node/id raw-val-cfg) node-id)
                                        :state-dir (or (:state-dir raw-val-cfg) state-dir)
                                        :http (merge {:enabled? false} (:http raw-val-cfg)))]
                     (mesh/start-mesh-node! val-cfg {:identity ident})))
        epoch-fn (when val-node
                   (or (:epoch-fn cfg)
                       (fn [] (long (or (:last-executed-finalized-epoch @(:state-atom val-node)) 0)))))
        inband-fetcher (when val-node
                         (or (:inband-snapshot-fetcher cfg)
                             (fn [pubkey nonce]
                               (when-let [st (some-> (:state-atom val-node) deref)]
                                 (when-let [snap (core-mesh/build-validator-chain-state-snapshot
                                                  st (:identity val-node) pubkey nonce)]
                                   [snap])))))
        gw-ctx (when-not (:service-gateway-atom cfg)
                 (http-shell/maybe-init-native-datalog-service-gateway! cfg ident))
        cfg (cond-> cfg
              epoch-fn (assoc :epoch-fn epoch-fn)
              inband-fetcher (assoc :inband-snapshot-fetcher inband-fetcher)
              (:service-gateway-atom gw-ctx) (assoc :service-gateway-atom (:service-gateway-atom gw-ctx)
                                                    :service-gateway-sign-fn (:service-gateway-sign-fn gw-ctx)
                                                    :service-gateway-wal-fn (:service-gateway-wal-fn gw-ctx)))
        tls-mgr (http-shell/init-tls-manager! {:state-dir state-dir
                                               :domain (or (:domain cfg) "localhost")})
        {:keys [pubkey identity all-nodes runtime]}
        (build-infra-runtime-from-config! cfg tls-mgr true val-node ident)
        peer-mesh (when (and (get-in cfg [:cluster :enabled?] true)
                             (> (count (get-in cfg [:cluster :nodes] {})) 1))
                    (infra/start-datachannel-peer-mesh! cfg runtime))
        dns-srv (when (get-in cfg [:dns :enabled?] true)
                  (dns-shell/start-dns-server! cfg runtime))
        http-srv (when (get-in cfg [:http :enabled?] true)
                   (http-shell/start-http-servers! cfg tls-mgr runtime))
        smtp-srv (when (get-in cfg [:smtp :enabled?] false)
                   (smtp-shell/start-smtp-server! cfg tls-mgr runtime))
        stun-cfg (:stun cfg)
        cluster-stun-port (get-in cfg [:cluster :stun-port])
        stun-enabled? (if (map? stun-cfg)
                        (get stun-cfg :enabled? true)
                        (boolean (or (:stun-port cfg) cluster-stun-port)))
        stun-srv (when stun-enabled?
                   (try
                     (infra/start-stun-server!
                      {:bind-ip (or (:bind-ip stun-cfg) "0.0.0.0")
                       :port (or (:port stun-cfg) (:stun-port cfg) cluster-stun-port)
                       :diagnose-fn (fn [eff]
                                      (infra/apply-shell-event! (:shell-atom runtime)
                                                                (assoc eff :fx/type :fx/diagnose)))})
                     (catch Exception e
                       (infra/apply-shell-event! (:shell-atom runtime)
                                                 {:fx/type :fx/diagnose
                                                  :reason :stun-bind-failed
                                                  :message (.getMessage e)})
                       nil)))
        upnp-cfg (:upnp cfg)
        upnp-res (when (:enabled? upnp-cfg)
                   (let [map-opts (merge {:dns-udp-port (:udp-port dns-srv)
                                          :dns-tcp-port (:tcp-port dns-srv)
                                          :http-port (:http-port http-srv)
                                          :https-port (:https-port http-srv)
                                          :domain (:domain cfg)}
                                         upnp-cfg)
                         m-res (upnp/ensure-ingress-port-mappings! map-opts)]
                     (doseq [eff (:effects m-res)]
                       (infra/apply-shell-event! (:shell-atom runtime)
                                                 (assoc eff :fx/type :fx/diagnose)))
                     (if (and (:ok? m-res) (get upnp-cfg :verify-reachability? true))
                       (let [gate-res (upnp/verify-external-reachability!
                                       (merge map-opts
                                              {:external-ip (:external-ip m-res)}))]
                         (doseq [eff (:effects gate-res)]
                           (infra/apply-shell-event! (:shell-atom runtime)
                                                     (assoc eff :fx/type :fx/diagnose)))
                         (assoc m-res :reachability gate-res :ok? (boolean (:ok? gate-res))))
                       m-res)))
        upnp-renewal (when (and (:enabled? upnp-cfg) (:ok? upnp-res))
                       (let [map-opts (merge {:dns-udp-port (:udp-port dns-srv)
                                              :dns-tcp-port (:tcp-port dns-srv)
                                              :http-port (:http-port http-srv)
                                              :https-port (:https-port http-srv)
                                              :domain (:domain cfg)}
                                             upnp-cfg)]
                         (upnp/start-upnp-renewal-loop! map-opts
                                                        {:diagnose-fn (fn [eff]
                                                                        (infra/apply-shell-event! (:shell-atom runtime)
                                                                                                  (assoc eff :fx/type :fx/diagnose)))})))
        acme-gate-ok? (or (not (:enabled? upnp-cfg))
                          (boolean (:ok? upnp-res)))
        acme-mgr (when (and (get-in cfg [:acme :enabled?] false) acme-gate-ok?)
                   (acme-shell/start-acme-loop! cfg runtime tls-mgr))]
    {:node-id node-id
     :pubkey pubkey
     :all-nodes all-nodes
     :identity identity
     :runtime runtime
     :validator val-node
     :peer-mesh peer-mesh
     :tls-manager tls-mgr
     :dns dns-srv
     :http http-srv
     :smtp smtp-srv
     :stun stun-srv
     :upnp upnp-res
     :upnp-renewal upnp-renewal
     :acme acme-mgr
     :updater-stop (when (:auto-update-pointer cfg)
                     (updater/start-jvm-auto-updater!
                      (auto-updater-opts
                       cfg node-id
                       {:current-epoch-fn #(some-> val-node :state-atom deref :epoch)
                        :mesh-connected-fn #(boolean (and val-node (mesh/has-open-mesh-peers? val-node)))
                        :mesh-chunk-fetch-fn (fn [cid eff]
                                               (let [r (infra/resolve-cid-blob! runtime cid)]
                                                 (if (and (:ok? r) (bytes? (get-in r [:blob :blob/bytes])))
                                                   {:ok? true :bytes (get-in r [:blob :blob/bytes]) :source :local-cas}
                                                   (if val-node
                                                     (mesh/fetch-mesh-chunks-from-peers! val-node cid eff)
                                                     {:ok? false :reason :mesh-disconnected}))))
                        :stop-node-fn! #(do (when val-node (mesh/stop-mesh-node! val-node))
                                            (infra/stop-subnet-runtime! runtime))})))
     :stop! (fn []
              (when val-node (mesh/stop-mesh-node! val-node))
              (when acme-mgr (acme-shell/stop-acme-loop! acme-mgr))
              (when upnp-renewal (upnp/stop-upnp-renewal-loop! upnp-renewal))
              (when (and upnp-res (:gateway upnp-res))
                (upnp/teardown-ingress-port-mappings! (:gateway upnp-res) (:mappings upnp-res) upnp-cfg))
              (when smtp-srv (smtp-shell/stop-smtp-server! smtp-srv))
              (when stun-srv ((:stop! stun-srv)))
              (when http-srv (http-shell/stop-http-servers! http-srv))
              (when dns-srv (dns-shell/stop-dns-server! dns-srv))
              (when peer-mesh (infra/stop-datachannel-peer-mesh! peer-mesh))
              (infra/stop-subnet-runtime! runtime))}))

(defn apply-startup-cold-root-recovery!
  "BIP-024 §2.5 (F4): Loads a Cold-Root Emergency Recovery bundle by `--cold-root-recovery-cid`
   from `<state-dir>/blobs/<cid>` or `<state-dir>/recovery/<cid>.fressian`, verifies SHA-256 == CID
   and Root Association supermajority signatures, and applies it to `state-atom`.
   Fails closed with counted `:diagnose` on missing/corrupt/untrusted bundles."
  [state-atom state-dir recovery-cid cfg]
  (when (and recovery-cid (not (str/blank? (str recovery-cid))))
    (let [norm-cid (str/lower-case (str/trim (str recovery-cid)))
          candidates [(io/file (str (or state-dir "data")) "blobs" norm-cid)
                      (io/file (str (or state-dir "data")) "recovery" (str norm-cid ".fressian"))
                      (io/file (str (or state-dir "data")) "recovery" norm-cid)]
          found ^java.io.File (first (filter #(.exists ^java.io.File %) candidates))
          raw-bytes (when found (java.nio.file.Files/readAllBytes (.toPath found)))
          ctx {:root-owner-multisig (or (:root-owner-multisig cfg)
                                        (:root-owner-multisig @state-atom))
               :network-uri (or (:network-uri cfg) (:network-uri @state-atom))
               :network-genesis-cid (or (:network-genesis-cid cfg) (:network-genesis-cid @state-atom))
               :advisory-twin-pubkeys (:advisory-twin-pubkeys @state-atom)}]
      (kernel-exec/swap-transition!
       state-atom
       (fn [st]
         (let [r (circle/verify-and-apply-cold-root-recovery-by-cid st norm-cid raw-bytes ctx)]
           [(if (:ok? r)
              (:state r)
              (update-in st [:diagnostics (or (:error r) :cold-root-recovery-rejected)] (fnil inc 0)))
            r]))))))

(defn- block-until-shutdown!
  [label stop-fn]
  (.addShutdownHook (Runtime/getRuntime)
                    (Thread. ^Runnable #(do (println (str "Shutting down " label "...")) (stop-fn))))
  (let [lock (Object.)] (locking lock (.wait lock))))

(defn- cmd-run
  "Runs a Bitecho mesh node given a config EDN file."
  ([config-file] (cmd-run config-file nil))
  ([config-file extra-opts]
   (let [cfg (merge (load-edn-config-or-exit config-file) extra-opts)
         tr-boot (updater/verify-boot-trusted-root! cfg)]
     (when-not (:ok? tr-boot)
       (die! (json/write-str
              {:event "diagnose"
               :reason (name (or (:error tr-boot) :trusted-root-manifest-unavailable))
               :lkg_recovery_action (name (or (:lkg-recovery-action tr-boot) :fail-closed))
               :lkg_available (boolean (:lkg-available? tr-boot))})))
     (let [node (mesh/start-mesh-node! cfg)]
       (when-let [rec-cid (:cold-root-recovery-cid cfg)]
         (when-let [sa (:state-atom node)]
           (let [r (apply-startup-cold-root-recovery! sa (:state-dir cfg) rec-cid cfg)]
             (when-not (:ok? r)
               (die! (str "FATAL: --cold-root-recovery-cid failed verification: " (:error r)))))))
       (when (:auto-update-pointer cfg)
         (when-let [stop-upd (updater/start-jvm-auto-updater!
                              (auto-updater-opts
                               cfg (:node-id node)
                               {:current-epoch-fn #(some-> (:state-atom node) deref :epoch)
                                :mesh-connected-fn #(mesh/has-open-mesh-peers? node)
                                :mesh-chunk-fetch-fn (fn [cid eff]
                                                       (let [bs (some-> (:state-atom node) deref (get-in [:data :blob-store :entries cid :bytes]))]
                                                         (if (bytes? bs)
                                                           {:ok? true :bytes bs :source :local-cas}
                                                           (mesh/fetch-mesh-chunks-from-peers! node cid eff))))
                                :stop-node-fn! #(mesh/stop-mesh-node! node)}))]
           (.addShutdownHook (Runtime/getRuntime) (Thread. ^Runnable stop-upd))))
       (println (format "Bitecho node started: id=%s pubkey=%s fingerprint=%s http=:%d"
                        (name (:node-id node)) (get-in node [:identity :pubkey-hex])
                        (get-in node [:identity :fingerprint]) (get-in cfg [:http :port] 8080)))
       (block-until-shutdown! "Bitecho node" (:stop! node))))))

(defn- print-identity-lines!
  [node-id state-dir id-data]
  (doseq [s [(str "Node: " (name node-id))
             (str "State directory: " state-dir)
             (str "Ed25519 Pubkey: " (:pubkey-hex id-data))
             (str "SHA-256 Fingerprint: " (:fingerprint id-data))
             (str "ICE ufrag: " (get-in id-data [:ice-creds :ufrag]))
             (str "ICE pwd: " (get-in id-data [:ice-creds :pwd]))]]
    (println s)))

(defn- cmd-print-identity
  "Prints the persistent node identity for a given config EDN file."
  [config-file]
  (let [cfg (load-edn-config-or-exit config-file)
        node-id (or (:node/id cfg) (:node-id cfg) :node-1)
        state-dir (or (:state-dir cfg) "data")
        id-data (if (.exists (io/file state-dir "cluster" "node-identity.edn"))
                  (infra/load-or-create-infra-peer-identity! state-dir node-id)
                  (identity/load-or-create-node-identity! state-dir node-id))]
    (print-identity-lines! node-id state-dir id-data)))

(defn- cmd-gen-keypair
  "Generates an Ed25519 keypair and optionally saves to output file."
  [& [output-file]]
  (let [kp-map (identity/generate-ed25519-keypair-map)]
    (if output-file
      (do (identity/write-keypair-file! output-file kp-map)
          (println (str "Wrote keypair to " output-file))
          (println (str "Ed25519 Pubkey: " (:pubkey-hex kp-map))))
      (do (println (str "Ed25519 Pubkey: " (:pubkey-hex kp-map)))
          (println "Pass an output file path (e.g. bitecho gen-keypair <path>) to persist private key securely with 0600 permissions.")))))

(defn- cmd-validate-config
  "Validates a Bitecho node configuration EDN file."
  [config-file]
  (let [cfg (try (load-edn-config-or-exit config-file)
                 (catch Exception e (die! (str "Error: failed to parse EDN in " config-file ": " (.getMessage e)))))
        res (core-mesh/validate-node-config cfg)]
    (if (:valid? res)
      (do (println (str "Config valid: " config-file)) (System/exit 0))
      (die! (str "Config invalid: " (:error res))))))

(defn- run-agent-cmd!
  [f]
  (try (f) (shutdown-agents) (System/exit 0)
       (catch Exception e (die! (str "Error: " (.getMessage e))))))

(defn- cmd-simulate-agents
  "Runs light agent swarm simulation against bootstrap nodes."
  [args]
  (run-agent-cmd! #(let [{:keys [bootstrap-file keypair-file opts]} (agent-sim/parse-sim-args args)]
                     (agent-sim/run-agent-simulation! bootstrap-file keypair-file opts))))

(defn- cmd-fund-agent
  "Sends a signed transfer from keypair to recipient across bootstrap nodes."
  [args]
  (run-agent-cmd! #(let [{:keys [bootstrap-file keypair-file recipient amount opts]} (agent-sim/parse-fund-args args)]
                     (agent-sim/run-fund-agent! bootstrap-file keypair-file recipient amount opts))))

(defn- cmd-sign-directory-pop
  "Signs a directory attestation descriptor from a PoP JSON string or file under a cold Directory Authority key."
  [args]
  (let [[dir-identity-path pop-json-str issued-epoch-str expires-epoch-str mailbox] args]
    (when-not (and dir-identity-path pop-json-str)
      (die! "Usage: bitecho sign-directory-pop <dir-identity-dir-or-file> <pop-json-or-file> [issued-epoch] [expires-epoch] [mailbox]"))
    (let [f (io/file dir-identity-path)
          _ (when-not (.exists f) (die! (str "Error: Directory identity path not found: " dir-identity-path)))
          id-file (cond
                    (.isFile f) f
                    (.exists (io/file f "identity" "node-identity.edn")) (io/file f "identity" "node-identity.edn")
                    (.exists (io/file f "node-identity.edn")) (io/file f "node-identity.edn"))
          ident (if id-file
                  (let [{:keys [pubkey-hex privkey-hex]} (fressian/read-edn-bounded (slurp id-file))]
                    {:pubkey-hex pubkey-hex :keypair {:public (basalt/hex->bytes pubkey-hex) :private (basalt/hex->bytes privkey-hex)}})
                  (identity/load-or-create-node-identity! dir-identity-path :directory))
          pop-file (io/file pop-json-str)
          pop-map (try (json/read-str (if (.exists pop-file) (slurp pop-file) pop-json-str))
                       (catch Exception e (die! (str "Error: Failed to parse PoP JSON: " (.getMessage e)))))]
      (when-not (and (map? pop-map) (hub-identity/verify-directory-pop pop-map))
        (die! "Error: Invalid Proof-of-Possession (PoP) structure or signature"))
      (let [issued-ep (when-not (str/blank? issued-epoch-str) (Long/parseLong (str issued-epoch-str)))
            expires-ep (when-not (str/blank? expires-epoch-str) (Long/parseLong (str expires-epoch-str)))
            opts (cond-> {} issued-ep (assoc :issued-epoch issued-ep) expires-ep (assoc :expires-epoch expires-ep) mailbox (assoc :mailbox mailbox))
            desc (hub-identity/sign-directory-descriptor (get-in ident [:keypair :private]) (:pubkey-hex ident) pop-map opts)
            v-res (hub-identity/verify-directory-descriptor desc (:pubkey-hex ident) (or issued-ep 0))]
        (when-not (:ok? v-res) (die! (str "Error: Failed to verify signed descriptor: " (:error v-res))))
        (println (json/write-str (into {} (for [[k v] desc]
                                            [(if (keyword? k)
                                               (if-let [ns (namespace k)] (str ns "/" (name k)) (name k))
                                               (str k)) v]))))
        (System/exit 0)))))

(defn- cmd-infra-node
  "Runs a unified Bitecho edge/infra node stack given a config EDN file."
  ([config-file] (cmd-infra-node config-file nil))
  ([config-file extra-args]
   (let [base-cfg (load-edn-config-or-exit config-file)
         cfg (try
               (let [merged (merge base-cfg
                                   (transport-rpc/parse-storage-rpc-cli-flags extra-args)
                                   (service-gw/parse-service-gateway-cli-flags extra-args)
                                   (into {} (for [[fl k] [["--enable-vault-dac-issuance" :enable-vault-dac-issuance?]
                                                          ["--enable-plugin-rpc" :enable-plugin-rpc?]
                                                          ["--plugin-allow-describe" :plugin-allow-describe?]
                                                          ["--enable-peer-devops-admin" :enable-peer-devops-admin?]]
                                                  :when (some #{fl} extra-args)]
                                              [k true])))]
                 (transport-rpc/resolve-storage-metering-policy merged)
                 (service-gw/resolve-native-datalog-gateway-policy merged)
                 merged)
               (catch clojure.lang.ExceptionInfo e (die! (str "Error: " (.getMessage e)))))
         stack (start-infra-node! cfg)]
     (println (format "Bitecho infra-node started: id=%s pubkey=%s dns=:%s https=:%s"
                      (name (:node-id stack)) (:pubkey stack)
                      (str (or (get-in stack [:dns :udp-port]) "off"))
                      (str (or (get-in stack [:http :https-port]) "off"))))
     (block-until-shutdown! "Bitecho infra-node" (:stop! stack)))))

(defn- with-infra-runtime!
  [config-file f]
  (let [cfg (assoc (load-edn-config-or-exit config-file) :heartbeat-ticker? false)
        {:keys [runtime]} (build-infra-runtime-from-config! cfg nil false)]
    (try (f runtime cfg)
         (finally (infra/stop-subnet-runtime! runtime)))))

(defn- cmd-migrate-infra
  "Migrates pre-cutover `clj-web` disk state into `bitecho.org/infra` Blobs + Pointers."
  [config-file]
  (with-infra-runtime! config-file #(println (json/write-str (infra/migrate-clj-web-state! %1 %2)))))

(defn- cmd-print-fingerprint
  "Prints DTLS SHA-256 fingerprint and Ed25519 pubkey for an infra node config."
  [config-file]
  (let [cfg (load-edn-config-or-exit config-file)
        state-dir (or (:state-dir cfg) "data/infra")
        node-id (or (:node/id cfg) (:node-id cfg) :ns1)]
    (print-identity-lines! node-id state-dir (infra/load-or-create-infra-peer-identity! state-dir node-id))))

(defn- cmd-list-mail
  "Lists active `mail/*` Pointers in an infra node's Subnet store."
  [config-file]
  (with-infra-runtime! config-file
    (fn [runtime _]
      (let [emails (infra/list-subnet-emails runtime)]
        (println (str "Found " (count emails) " emails:"))
        (doseq [{:keys [id from to subject]} emails]
          (println (format "  [%s] From: %s | To: %s | Subject: %s" id from to subject)))))))

(defn- cmd-read-mail
  "Reads a specific or `latest` email from an infra node's Subnet store."
  [config-file target]
  (with-infra-runtime! config-file
    (fn [runtime _]
      (if-let [{:keys [id from to subject body]} (infra/read-subnet-email runtime target)]
        (doseq [s ["============================================================"
                   (str "ID:      " id) (str "From:    " from) (str "To:      " to) (str "Subject: " subject)
                   "------------------------------------------------------------" body
                   "============================================================"]]
          (println s))
        (println (str "Email not found: " (or target "latest")))))))

(defn- cmd-delete-mail
  "Tombstones (`:pointer/target nil`) matching `mail/*` Pointers in an infra node's Subnet store."
  [config-file target]
  (with-infra-runtime! config-file
    (fn [runtime _]
      (let [res (infra/delete-subnet-emails! runtime target)]
        (println (str "Deleted " (:count res) " email(s): " (str/join ", " (:deleted res))))))))

(defn light-node-result->exit-code
  "Pure exit-code mapper for JVM `light-node` CLI invocations (`BIP-048` Wave 2 Patch 7 + Patch 10).
   Returns `1` for any fail-closed CLI error map (`{\"ok\" false}`, `{:ok? false}`,
   `unknown-cli-flag`, or `invalid-bool-flag-value`) across all modes, else `0`."
  [_rest-args res]
  (if (and (map? res)
           (or (false? (get res "ok"))
               (false? (:ok? res))
               (#{"unknown-cli-flag" "invalid-bool-flag-value"} (get res "error"))))
    1
    0))

(defn -main
  "Main CLI entrypoint."
  [& args]
  (let [[cmd & rest-args] args
        req1 #(if-let [a (first rest-args)] (% a) (do (print-usage) (System/exit 1)))]
    (case cmd
      "run" (req1 cmd-run)
      "infra-node" (req1 #(cmd-infra-node % (rest rest-args)))
      "migrate-infra" (req1 cmd-migrate-infra)
      "print-fingerprint" (req1 cmd-print-fingerprint)
      "list-mail" (req1 cmd-list-mail)
      "read-mail" (req1 #(cmd-read-mail % (second rest-args)))
      "delete-mail" (req1 #(cmd-delete-mail % (second rest-args)))
      "print-identity" (req1 cmd-print-identity)
      "gen-keypair" (apply cmd-gen-keypair rest-args)
      "validate-config" (req1 cmd-validate-config)
      "simulate-agents" (cmd-simulate-agents rest-args)
      "fund-agent" (cmd-fund-agent rest-args)
      "light-node" (let [res (light-node/run-light-node-cli! rest-args)
                         code (light-node-result->exit-code rest-args res)]
                     (when (pos? code) (System/exit code)))
      "sign-directory-pop" (cmd-sign-directory-pop rest-args)
      (do (print-usage) (when (seq args) (System/exit 1))))))
