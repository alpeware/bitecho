(ns bitecho.shell.agent-sim
  "Light Agent Swarm Simulator: pure envelope builders and WebRTC DataChannel swarm runner."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.account :as account]
            [bitecho.fressian :as fressian]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.sieve.core :as sieve]
            [clojure.string :as str]
            [datachannel.api :as api])
  (:import [java.nio.charset StandardCharsets]
           [java.util UUID]))

;; ---------------------------------------------------------------------------
;; Pure Protocol-Event Builders & CLI Parser
;; ---------------------------------------------------------------------------

(defn- derive-sim-mldsa65-signer
  [priv-bytes]
  (when (bytes? priv-bytes)
    (let [seed (crypto/sha256 priv-bytes)
          kp (pqc/mldsa65-keygen-deterministic seed)
          pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
      {:signer-alg :mldsa65
       :signer-pk (:public-key kp)
       :signer-sk (:private-key kp)
       :principal-id pid})))

(defn build-gossip-envelope
  "Builds a signed Sieve gossip message with burn-amount and wraps it in a signed Envelope v2 (`:v 2`).
   Includes optional :subnet-id (default 'global') on the agent event."
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount]
   (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount "global"))
  ([sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id]
   (let [sender-pub-bytes (if (bytes? sender-pub-hex)
                            sender-pub-hex
                            (basalt/hex->bytes sender-pub-hex))
         pub-hex (if (string? sender-pub-hex)
                   sender-pub-hex
                   (basalt/bytes->hex sender-pub-hex))
         sieve-msg (sieve/wrap-message payload-bytes sender-priv-bytes sender-pub-bytes burn-amount)
         message-id (basalt/bytes->hex (crypto/sha256 payload-bytes))
         agent-event {:type :receive-gossip
                      :subnet-id (str (or subnet-id "global"))
                      :message (assoc sieve-msg :message-id message-id)}]
     (core-mesh/wrap-agent-event agent-event pub-hex sender-priv-bytes nil
                                 {:mldsa65-signer (derive-sim-mldsa65-signer sender-priv-bytes)}))))

(defn build-transfer-gossip-envelope
  "Creates a signed account Transfer, serializes it as an EDN payload, and wraps it in a gossip envelope.
   Returns {:envelope envelope :transfer signed-transfer :transfer-hash transfer-hash}."
  ([sender-pub-hex sender-priv-bytes transfer-opts burn-amount]
   (build-transfer-gossip-envelope sender-pub-hex sender-priv-bytes transfer-opts burn-amount "global"))
  ([sender-pub-hex sender-priv-bytes transfer-opts burn-amount subnet-id]
   (let [unsigned (assoc transfer-opts :sender sender-pub-hex)
         signed-transfer (account/create-transfer sender-priv-bytes unsigned)
         transfer-map (into {} signed-transfer)
         payload-bytes (fressian/encode-canonical {:transfer transfer-map})
         envelope (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount subnet-id)
         thash (account/transfer-hash signed-transfer)]
     {:envelope envelope
      :transfer signed-transfer
      :transfer-hash thash})))

(defn build-home-set-envelope
  "Builds a signed Envelope v2 (`:v 2`) registering Rendezvous home-set candidates for callee,
   optionally including ICE credentials for bidirectional keepalive."
  ([agent-pub-hex agent-priv-bytes candidates price epoch]
   (build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch nil nil))
  ([agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd]
   (let [candidate-maps (mapv (fn [c] (if (map? c) (assoc c :price (or (:price c) price)) {:node-id c :price price})) candidates)
         event (cond-> {:type :register-home-set
                        :callee agent-pub-hex
                        :candidates candidate-maps
                        :price price
                        :price-max price
                        :epoch epoch}
                 ice-ufrag (assoc :ice-ufrag ice-ufrag)
                 ice-pwd (assoc :ice-pwd ice-pwd))]
     (core-mesh/wrap-agent-event event agent-pub-hex agent-priv-bytes nil
                                 {:mldsa65-signer (derive-sim-mldsa65-signer agent-priv-bytes)}))))

(defn parse-sim-args
  "Parses CLI arguments for simulate-agents:
   <bootstrap.edn> <keypair.edn> [--agents N] [--messages M] [--burn B].
   Defaults: :agents 10, :messages 30, :burn 500."
  [args]
  (let [[bootstrap-file keypair-file & flag-args] args]
    (when (or (nil? bootstrap-file) (nil? keypair-file)
              (str/starts-with? bootstrap-file "-")
              (str/starts-with? keypair-file "-"))
      (throw (ex-info "Usage: simulate-agents <bootstrap.edn> <keypair.edn> [--agents N] [--messages M] [--burn B]"
                      {:args args})))
    (loop [remaining flag-args
           opts {:agents 10 :messages 30 :burn 500}]
      (if (empty? remaining)
        {:bootstrap-file bootstrap-file
         :keypair-file keypair-file
         :opts opts}
        (let [flag (first remaining)
              val-str (second remaining)]
          (when (or (nil? val-str) (str/starts-with? val-str "--"))
            (throw (ex-info (str "Missing argument for flag " flag) {:flag flag :remaining remaining})))
          (let [v (try (Long/parseLong val-str)
                       (catch Exception _
                         (throw (ex-info (str "Invalid integer for flag " flag ": " val-str)
                                         {:flag flag :val val-str}))))]
            (case flag
              ("--agents" "-a")
              (recur (nnext remaining) (assoc opts :agents (int v)))

              ("--messages" "-m")
              (recur (nnext remaining) (assoc opts :messages (int v)))

              ("--burn" "-b")
              (recur (nnext remaining) (assoc opts :burn v))

              (throw (ex-info (str "Unknown flag: " flag) {:flag flag})))))))))

(defn parse-fund-args
  "Parses CLI arguments for fund-agent:
   <bootstrap.edn> <keypair.edn> <recipient-pubkey-hex> <amount> [--seq S] [--deps D] [--burn B].
   Defaults: :seq 1, :deps [], :burn 100."
  [args]
  (let [[bootstrap-file keypair-file recipient amount-str & flag-args] args]
    (when (or (nil? bootstrap-file) (nil? keypair-file) (nil? recipient) (nil? amount-str)
              (str/starts-with? bootstrap-file "-")
              (str/starts-with? keypair-file "-")
              (str/starts-with? recipient "-")
              (str/starts-with? amount-str "-"))
      (throw (ex-info "Usage: fund-agent <bootstrap.edn> <keypair.edn> <recipient-pubkey-hex> <amount> [--seq S] [--deps D] [--burn B]"
                      {:args args})))
    (let [resolved-recipient (if (str/starts-with? (str/lower-case recipient) "ech1")
                               (if-let [decoded (bech32m/bech32m->pubkey recipient)]
                                 (:spki-hex decoded)
                                 (throw (ex-info (str "Invalid Bech32m recipient address: " recipient)
                                                 {:recipient recipient})))
                               recipient)
          amount (try (let [v (Long/parseLong amount-str)]
                        (when-not (pos? v)
                          (throw (ex-info "Amount must be positive" {:amount v})))
                        v)
                      (catch Exception e
                        (if (instance? clojure.lang.ExceptionInfo e)
                          (throw e)
                          (throw (ex-info (str "Invalid integer for amount: " amount-str)
                                          {:amount amount-str})))))]
      (loop [remaining flag-args
             opts {:seq 1 :deps [] :burn 100}]
        (if (empty? remaining)
          {:bootstrap-file bootstrap-file
           :keypair-file keypair-file
           :recipient resolved-recipient
           :amount amount
           :opts opts}
          (let [flag (first remaining)
                val-str (second remaining)]
            (when (or (nil? val-str) (str/starts-with? val-str "--"))
              (throw (ex-info (str "Missing argument for flag " flag) {:flag flag :remaining remaining})))
            (case flag
              ("--seq" "-s")
              (let [s (try (Long/parseLong val-str)
                           (catch Exception _
                             (throw (ex-info (str "Invalid integer for flag " flag ": " val-str)
                                             {:flag flag :val val-str}))))]
                (recur (nnext remaining) (assoc opts :seq s)))

              ("--deps" "-d")
              (let [d (try (let [parsed (fressian/read-edn-bounded val-str)]
                             (if (coll? parsed) (vec parsed) [parsed]))
                           (catch Exception _
                             (throw (ex-info (str "Invalid EDN vector for flag " flag ": " val-str)
                                             {:flag flag :val val-str}))))]
                (recur (nnext remaining) (assoc opts :deps d)))

              ("--burn" "-b")
              (let [b (try (Long/parseLong val-str)
                           (catch Exception _
                             (throw (ex-info (str "Invalid integer for flag " flag ": " val-str)
                                             {:flag flag :val val-str}))))]
                (recur (nnext remaining) (assoc opts :burn b)))

              (throw (ex-info (str "Unknown flag: " flag) {:flag flag})))))))))

;; ---------------------------------------------------------------------------
;; Boundary Light Agent Swarm Runner
;; ---------------------------------------------------------------------------

(defn- connect-light-agent!
  "Connects a single client DataChannel node to a validator agent port.
   Returns a connection map with :agent-id, :node, :channel-id, :connected?."
  [agent-idx validator-cfg timeout-ms]
  (try
    (let [node (api/create-node {:port 0 :setup "active"})
          channel-id (volatile! nil)
          ready-prom (promise)
          remote-sdp {:ip (:ip validator-cfg)
                      :port (int (or (:agent-port validator-cfg) 5010))
                      :fingerprint (env2/normalize-fingerprint (:fingerprint validator-cfg))
                      :remote-ice-ufrag (:ice-ufrag validator-cfg)
                      :remote-ice-pwd (:ice-pwd validator-cfg)}
          callbacks {:on-open (fn [evt]
                                (let [cid (or (:channel-id evt)
                                              (api/create-data-channel! node "bitecho" {:ordered true}))]
                                  (vreset! channel-id cid)
                                  (deliver ready-prom true)))
                     :on-close (fn [_]
                                 (vreset! channel-id nil))
                     :on-message (fn [_] nil)}]
      (api/start! node remote-sdp callbacks)
      (let [connected? (deref ready-prom timeout-ms false)]
        {:agent-id agent-idx
         :node node
         :channel-id channel-id
         :connected? (boolean (and connected? (some? @channel-id)))}))
    (catch Exception e
      {:agent-id agent-idx
       :node nil
       :channel-id nil
       :connected? false
       :error (.getMessage e)})))

(defn- connect-swarm!
  "Spawns light agent connections in parallel, round-robin across validator nodes."
  [validator-nodes target-agents timeout-ms]
  (let [val-count (count validator-nodes)]
    (vec
     (pmap (fn [idx]
             (let [vcfg (nth validator-nodes (mod idx val-count))]
               (connect-light-agent! idx vcfg timeout-ms)))
           (range target-agents)))))

(defn- close-swarm!
  "Cleanly terminates all light agent DataChannel nodes."
  [connections]
  (doseq [conn connections
          :when (:node conn)]
    (try
      (api/close! (:node conn))
      (catch Exception _ nil))))

(defn- distribute-swarm-messages!
  "Distributes M unique signed gossip messages across the connected light agent channels."
  [connections sender-pub-hex sender-priv-bytes message-count burn-amount]
  (let [pacing-ms 20
        active-conns (filterv :connected? connections)
        active-count (count active-conns)]
    (if (zero? active-count)
      0
      (reduce
       (fn [sent i]
         (let [conn (nth active-conns (mod i active-count))
               cid (some-> (:channel-id conn) deref)
               sent' (if (some? cid)
                       (let [payload-str (format "bitecho-sim-msg-%d-%d-%s"
                                                 i
                                                 (System/currentTimeMillis)
                                                 (UUID/randomUUID))
                             payload-bytes (.getBytes ^String payload-str StandardCharsets/UTF_8)
                             envelope (build-gossip-envelope sender-pub-hex sender-priv-bytes payload-bytes burn-amount)
                             frozen (fressian/encode-wire envelope)]
                         (try
                           (api/send! (:node conn) frozen cid)
                           (inc sent)
                           (catch Exception _ sent)))
                       sent)]
           (Thread/sleep (long pacing-ms))
           sent'))
       0
       (range message-count)))))

(defn run-agent-simulation!
  "Boundary swarm runner: connects N light agents to Devnet validators and transmits M signed gossip frames."
  ([bootstrap-file keypair-file]
   (run-agent-simulation! bootstrap-file keypair-file {}))
  ([bootstrap-file keypair-file opts]
   (let [bootstrap-cfg (if (string? bootstrap-file)
                         (fressian/read-edn-bounded (slurp bootstrap-file))
                         bootstrap-file)
         keypair-map (if (string? keypair-file)
                       (fressian/read-edn-bounded (slurp keypair-file))
                       keypair-file)
         target-agents (int (or (:agents opts) 10))
         message-count (int (or (:messages opts) 30))
         burn-amount (or (:burn opts) 500)
         val-map (or (:nodes bootstrap-cfg) {})
         val-nodes (vec (sort-by :ip (vals val-map)))]
     (when (empty? val-nodes)
       (throw (ex-info "No validator nodes found in bootstrap config" {:bootstrap-cfg bootstrap-cfg})))
     (let [sender-pub-hex (or (:pubkey-hex keypair-map) (:pubkey keypair-map))
           sender-priv-hex (or (:privkey-hex keypair-map) (:privkey keypair-map))
           sender-priv-bytes (basalt/hex->bytes sender-priv-hex)
           _ (println (format "Connecting %d light agents across %d validators..." target-agents (count val-nodes)))
           connections (connect-swarm! val-nodes target-agents 10000)
           connected-count (count (filter :connected? connections))]
       (println (format "%d/%d light agents successfully connected via WebRTC DataChannel."
                        connected-count target-agents))
       (let [sent-count (if (pos? connected-count)
                          (do
                            (println (format "Transmitting %d signed gossip envelopes (burn=%d each)..."
                                             message-count burn-amount))
                            (distribute-swarm-messages! connections sender-pub-hex sender-priv-bytes message-count burn-amount))
                          0)]
         (Thread/sleep 1500)
         (close-swarm! connections)
         (let [summary {:connected-agents connected-count
                        :target-agents target-agents
                        :messages-sent sent-count
                        :total-burn-submitted (* sent-count burn-amount)}]
           (println (format "Simulation complete: %d/%d agents connected, %d messages sent, %d total burn."
                            (:connected-agents summary)
                            (:target-agents summary)
                            (:messages-sent summary)
                            (:total-burn-submitted summary)))
           summary))))))

(defn run-fund-agent!
  "Boundary fund runner: connects to bootstrap validators, constructs a signed transfer envelope,
   and broadcasts to all connected validators."
  ([bootstrap-file keypair-file recipient amount]
   (run-fund-agent! bootstrap-file keypair-file recipient amount {}))
  ([bootstrap-file keypair-file recipient amount opts]
   (let [bootstrap-cfg (if (string? bootstrap-file)
                         (fressian/read-edn-bounded (slurp bootstrap-file))
                         bootstrap-file)
         keypair-map (if (string? keypair-file)
                       (fressian/read-edn-bounded (slurp keypair-file))
                       keypair-file)
         val-map (or (:nodes bootstrap-cfg) {})
         val-nodes (vec (sort-by :ip (vals val-map)))]
     (when (empty? val-nodes)
       (throw (ex-info "No validator nodes found in bootstrap config" {:bootstrap-cfg bootstrap-cfg})))
     (let [sender-pub-hex (or (:pubkey-hex keypair-map) (:pubkey keypair-map))
           sender-priv-hex (or (:privkey-hex keypair-map) (:privkey keypair-map))
           sender-priv-bytes (if (bytes? sender-priv-hex)
                               sender-priv-hex
                               (basalt/hex->bytes sender-priv-hex))
           seq-num (long (or (:seq opts) 1))
           deps (vec (or (:deps opts) []))
           burn-amount (long (or (:burn opts) 100))
           amt (long amount)
           transfer-opts {:receiver recipient
                          :amount amt
                          :seq seq-num
                          :deps deps}
           {:keys [envelope transfer-hash]} (build-transfer-gossip-envelope sender-pub-hex
                                                                            sender-priv-bytes
                                                                            transfer-opts
                                                                            burn-amount)
           frozen (fressian/encode-wire envelope)
           _ (println (format "Connecting to %d validator nodes..." (count val-nodes)))
           connections (connect-swarm! val-nodes (count val-nodes) 10000)
           active-conns (filterv :connected? connections)
           connected-count (count active-conns)]
       (println (format "%d/%d validators successfully connected via WebRTC DataChannel."
                        connected-count (count val-nodes)))
       (when (pos? connected-count)
         (println (format "Broadcasting transfer %s (%d ECH, seq=%d) to %d validators..."
                          transfer-hash amt seq-num connected-count))
         (doseq [conn active-conns]
           (when-let [cid @(:channel-id conn)]
             (try
               (api/send! (:node conn) frozen cid)
               (catch Exception _ nil)))))
       (Thread/sleep 1500)
       (close-swarm! connections)
       (let [summary {:ok true
                      :recipient recipient
                      :amount amt
                      :seq seq-num
                      :transfer-hash transfer-hash
                      :validators-reached connected-count}]
         (println (format "Fund agent complete: transfer %s (%d ECH, seq=%d) reached %d validators."
                          transfer-hash amt seq-num connected-count))
         summary)))))
