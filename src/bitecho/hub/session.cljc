(ns bitecho.hub.session
  "BIP-059-S6-5e: Pure Sans-IO Sealed Sessions, Rendezvous, P2P Offer/Answer,
   Outbox Retransmission & Wire Session Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - 0 inline diagnostic map updates (all diagnostic counters route through `hub.common/bump-diag`).
   - Mounted into `bitecho.kernel` at `[:durable :hub/session]` via `bitecho.fx/mount`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.config :as config]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.economy.escrow :as escrow]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.rendezvous.core :as rendezvous]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [clojure.string :as str]))

(def ^:private empty-bytes
  #?(:clj (byte-array 0)
     :cljs (js/Uint8Array. 0)))

(def ^:private max-safe-js-seq 9007199254740991)

(defn build-home-set-envelope
  "Builds a signed `:register-home-set` agent envelope across JVM and ClojureScript."
  ([agent-pub-hex agent-priv-bytes candidates price epoch]
   (build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch nil nil nil))
  ([agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd]
   (build-home-set-envelope agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd nil))
  ([agent-pub-hex agent-priv-bytes candidates price epoch ice-ufrag ice-pwd opts]
   (let [candidate-maps (mapv (fn [c] (if (map? c) (assoc c :price (or (:price c) price)) {:node-id c :price price})) candidates)
         event (cond-> {:type :register-home-set
                        :callee agent-pub-hex
                        :candidates candidate-maps
                        :price price
                        :price-max price
                        :epoch epoch}
                 ice-ufrag (assoc :ice-ufrag ice-ufrag)
                 ice-pwd (assoc :ice-pwd ice-pwd))]
     (common/wrap-agent-event event agent-pub-hex agent-priv-bytes nil opts))))

(defn- resolve-accept-session-id
  "Resolves an accept session id from cmd-map or caller identifier in pending-offers."
  [state cmd-map]
  (let [raw-sid (or (get cmd-map "session_id") (get cmd-map "session-id")
                    (:session_id cmd-map) (:session-id cmd-map))]
    (if (and raw-sid (or (contains? (:pending-offers state) raw-sid)
                         (contains? (:sessions state) raw-sid)))
      raw-sid
      (let [target (or raw-sid (get cmd-map "caller") (get cmd-map "peer")
                       (:caller cmd-map) (:peer cmd-map))
            resolved (when target (common/resolve-counterparty state target))]
        (if (and resolved (:ok? resolved))
          (let [matching (->> (:pending-offers state)
                              (filter (fn [[_ offer]] (= (:caller offer) (:pubkey resolved))))
                              (sort-by (fn [[sid offer]] [(long (or (:epoch offer) 0)) (str sid)])))]
            (if (seq matching)
              (first (last matching))
              raw-sid))
          raw-sid)))))

(defn exec-register-home-set
  "Registers callee rendezvous home-set candidates and returns signed envelopes."
  ([state cmd-map privkey-bytes]
   (exec-register-home-set state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [p-b (long (or (get cmd-map "price") 0))
         p-b-max (long (or (get cmd-map "price_max") p-b 0))
         explicit-nodes (seq (remove str/blank? (map str (get cmd-map "home_nodes"))))
         known-nodes (keys (get-in state [:bootstrap :nodes]))
         nodes (if explicit-nodes (mapv keyword explicit-nodes) (vec known-nodes))]
     (if (and explicit-nodes (or (empty? known-nodes) (not-every? (set known-nodes) nodes)))
       {:state state
        :response {"ok" false "error" "unknown-home-node"}
        :net-envelopes []
        :stdout-events []}
       (let [candidate-maps (mapv (fn [cid] {:node-id cid :responsive? true :latency-ms 10 :price p-b}) nodes)
             hs (rendezvous/register-home-set candidate-maps p-b p-b-max)
             my-pub (:pubkey state)
             ice-ufrag (get-in state [:ice-creds :ufrag])
             ice-pwd (get-in state [:ice-creds :pwd])]
         {:state (assoc state :home-set (:home-nodes hs))
          :response {"ok" true
                     "status" (name (:status hs :ok))
                     "price" (:price hs p-b)
                     "home_nodes" (mapv #(name (or (:node-id %) %)) (:home-nodes hs))}
          :net-envelopes [(build-home-set-envelope my-pub privkey-bytes nodes p-b (:epoch state) ice-ufrag ice-pwd opts)
                          (build-home-set-envelope my-pub privkey-bytes nodes p-b nil ice-ufrag ice-pwd opts)]
          :stdout-events []})))))

(defn resolve-offer-network-uri
  "Pure BIP-040 Wave B2 (`F-D26-2`) helper ensuring newly constructed offers NEVER omit `:network-uri`."
  [state]
  (or (config/resolve-network-uri (:network-uri state))
      (config/resolve-network-uri (:bootstrap state))
      (config/resolve-network-uri (:subnet-id state))
      config/default-network-uri))

(defn compute-offer-hash
  "Computes deterministic offer-hash binding session-id, caller, callee, ephemeral key, epoch, price, home-node,
   optional :crypto-suites, and optional DAC.
   Recreates the exact base format with optional |<suites-csv> and optional |<dac-id> appended."
  [offer-map]
  (let [caller (str (or (:caller offer-map) (get offer-map "caller") ""))
        callee (str (or (:callee offer-map) (get offer-map "callee") ""))
        eph-pub (str (or (:caller-ephemeral-pub offer-map) (get offer-map "caller_ephemeral_pub") (get offer-map "caller-ephemeral-pub")
                         (:caller-x25519 offer-map) (get offer-map "caller_x25519") (get offer-map "caller-x25519") ""))
        sid (str (or (:session-id offer-map) (get offer-map "session_id") (get offer-map "session-id")
                     (when (and (seq caller) (seq callee) (seq eph-pub))
                       (hub-msg/compute-session-id caller callee eph-pub))
                     ""))
        epoch (common/parse-long-safe (or (:epoch offer-map) (get offer-map "epoch")) 0)
        price-or-burn (common/parse-long-safe (or (:price offer-map) (get offer-map "price")
                                                  (:burn offer-map) (get offer-map "burn")) 0)
        home-node (or (:home-node offer-map) (get offer-map "home_node") (get offer-map "home-node") "")
        hn-str (cond
                 (string? home-node) home-node
                 (or (keyword? home-node) (symbol? home-node)) (name home-node)
                 :else (str (or home-node "")))
        suites (or (:crypto-suites offer-map) (get offer-map "crypto_suites") (get offer-map "crypto-suites"))
        suites-str (when (seq suites)
                     (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))
        dac (or (:dac offer-map) (get offer-map "dac"))
        dac-id (or (:dac-id offer-map) (get offer-map "dac_id") (get offer-map "dac-id")
                   (when dac (or (:dac-id dac) (get dac "dac_id") (get dac "dac-id") (:dac_id dac))))
        subnet (or (:subnet-id offer-map) (get offer-map "subnet_id") (get offer-map "subnet-id"))
        subnet-str (when (and (string? subnet) (not (str/blank? subnet)) (not= subnet "global"))
                     subnet)
        net-uri (or (:network-uri offer-map) (get offer-map "network_uri") (get offer-map "network-uri"))
        net-str (when (and (string? net-uri) (not (str/blank? net-uri)))
                  (str/trim net-uri))
        base-input (str sid "-" caller "-" callee "-" eph-pub "-" epoch "-" price-or-burn "-" hn-str)
        with-suites (if (seq suites-str)
                      (str base-input "|" suites-str)
                      base-input)
        with-dac (if (and (string? dac-id) (not (str/blank? dac-id)))
                   (str with-suites "|" dac-id)
                   with-suites)
        with-subnet (if subnet-str
                      (str with-dac "|" subnet-str)
                      with-dac)
        hash-input (if net-str
                     (str with-subnet "|net:" net-str)
                     with-subnet)]
    (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes hash-input)))))

(defn matching-offer-hash?
  "Pure predicate checking whether an offer hash matches across equivalent candidate subnet IDs
   and rolling upgrade tolerance between network-bound and legacy unbound hashes."
  [offer-map state expected-offer-hash]
  (let [candidate-subnets (distinct (remove nil? [(:subnet-id offer-map)
                                                  (:subnet-id state)
                                                  (when (config/equivalent-subnet-id? (or (:subnet-id state) "global") (or (:subnet-id offer-map) "global")) "global")
                                                  (when (config/equivalent-subnet-id? (or (:subnet-id state) "global") "devnet.bitecho.org") "devnet.bitecho.org")
                                                  "global"]))
        candidate-offers (concat [offer-map]
                                 (when (or (:network-uri offer-map) (get offer-map "network_uri") (get offer-map "network-uri"))
                                   [(dissoc offer-map :network-uri "network-uri" "network_uri")])
                                 (when (and (not (:network-uri offer-map)) (not (get offer-map "network_uri")) (not (get offer-map "network-uri"))
                                            (:network-uri state))
                                   [(assoc offer-map :network-uri (:network-uri state))]))]
    (boolean
     (some (fn [sub-id]
             (some (fn [cand-offer]
                     (let [cand-with-sub (assoc cand-offer :subnet-id sub-id)]
                       (or (= (compute-offer-hash cand-with-sub) expected-offer-hash)
                           (= (sealed/offer-hash cand-with-sub) expected-offer-hash))))
                   candidate-offers))
           candidate-subnets))))

(defn canonical-rendezvous-header-str
  "Computes canonical string for Phase 1 :rendezvous-offer-header caller signature,
   optionally binding :crypto-suites."
  ([caller callee offer-hash epoch burn topic home-node dac-id]
   (canonical-rendezvous-header-str caller callee offer-hash epoch burn topic home-node dac-id nil))
  ([caller callee offer-hash epoch burn topic home-node dac-id suites]
   (let [base (str "bitecho-rendezvous-header-v1|"
                   caller "|" callee "|" offer-hash "|"
                   (long epoch) "|" (long burn) "|"
                   (or topic "") "|" (or home-node "") "|" (or dac-id ""))
         suites-str (when (seq suites)
                      (str/join "," (map #(if (keyword? %) (name %) (str %)) suites)))]
     (if (seq suites-str)
       (str base "|" suites-str)
       base))))

(defn canonical-rendezvous-ack-str
  "Computes canonical string for Phase 1b :rendezvous-ack-voucher callee signature,
   optionally binding :selected-suite."
  ([caller callee offer-hash callee-x25519 epoch ack-sig]
   (canonical-rendezvous-ack-str caller callee offer-hash callee-x25519 epoch ack-sig nil))
  ([caller callee offer-hash callee-x25519 epoch ack-sig selected-suite]
   (let [base (str "bitecho-rendezvous-ack-v1|"
                   caller "|" callee "|" offer-hash "|"
                   callee-x25519 "|" (long epoch) "|" ack-sig)]
     (if (and (string? selected-suite) (not (str/blank? selected-suite)))
       (str base "|" selected-suite)
       base))))

(defn canonical-rendezvous-reveal-str
  "Computes canonical string for Phase 2 :rendezvous-reveal caller signature."
  [session-id caller callee offer-hash caller-x25519 epoch]
  (str "bitecho-rendezvous-reveal-v1|"
       session-id "|" caller "|" callee "|" offer-hash "|"
       caller-x25519 "|" (long epoch)))

(defn exec-rendezvous-policy
  "Configures pure rendezvous policy for Callee introducer introduction."
  [state cmd-map]
  (let [curr-pol (or (:rendezvous-policy state)
                     {:auto-accept? false :min-burn 0 :price 10 :allowlist #{} :home-node "default-home"})
        raw-min-burn (or (get cmd-map "min_burn") (get cmd-map "min-burn")
                         (:min_burn cmd-map) (:min-burn cmd-map))
        raw-price (or (get cmd-map "price") (:price cmd-map))
        min-burn-val (when (some? raw-min-burn) (common/parse-long-safe raw-min-burn :invalid))
        price-val (when (some? raw-price) (common/parse-long-safe raw-price :invalid))]
    (if (or (and (some? raw-min-burn) (or (= min-burn-val :invalid) (< min-burn-val 0)))
            (and (some? raw-price) (or (= price-val :invalid) (< price-val 0))))
      {:state state
       :response {"ok" false "error" "invalid-policy-numeric"}
       :net-envelopes []
       :stdout-events []}
      (let [allowlist-raw (or (get cmd-map "allowlist") (:allowlist cmd-map))
            allowlist-resolved (when (some? allowlist-raw)
                                 (let [items (cond (sequential? allowlist-raw) allowlist-raw
                                                   (set? allowlist-raw) (vec allowlist-raw)
                                                   (string? allowlist-raw) (str/split allowlist-raw #",")
                                                   :else [])]
                                   (into #{}
                                         (keep (fn [item]
                                                 (let [s (str/trim (str item))]
                                                   (when (seq s)
                                                     (let [res (common/resolve-counterparty state s)]
                                                       (if (:ok? res)
                                                         (:pubkey res)
                                                         (common/normalize-pubkey-hex s))))))
                                               items))))
            home-node-val (let [hn (or (get cmd-map "home_node") (get cmd-map "home-node")
                                       (:home_node cmd-map) (:home-node cmd-map))]
                            (when (some? hn)
                              (if (keyword? hn) (name hn) (str hn))))
            auto-accept-val (let [aa (or (get cmd-map "auto_accept") (get cmd-map "auto-accept")
                                         (get cmd-map "auto_accept?") (get cmd-map "auto-accept?")
                                         (:auto_accept cmd-map) (:auto-accept cmd-map)
                                         (:auto_accept? cmd-map) (:auto-accept? cmd-map))]
                              (when (some? aa) (boolean aa)))
            updated-pol (cond-> curr-pol
                          (some? min-burn-val) (assoc :min-burn min-burn-val)
                          (some? price-val) (assoc :price price-val)
                          (some? allowlist-resolved) (assoc :allowlist allowlist-resolved)
                          (some? home-node-val) (assoc :home-node home-node-val)
                          (some? auto-accept-val) (assoc :auto-accept? auto-accept-val))
            new-state (assoc state :rendezvous-policy updated-pol)]
        {:state new-state
         :response {"ok" true
                    "rendezvous_policy" {"min_burn" (:min-burn updated-pol)
                                         "price" (:price updated-pol)
                                         "allowlist" (vec (sort (:allowlist updated-pol #{})))
                                         "home_node" (:home-node updated-pol)
                                         "auto_accept" (:auto-accept? updated-pol)}}
         :net-envelopes []
         :stdout-events []}))))

(defn- rendezvous-classical-suites
  "Filters advertised crypto suites to classical v1 suites for the 2-phase rendezvous
   handshake (which currently performs X25519 without ML-KEM-768), preventing suite-v2
   mislabeling / silent PQC downgrade."
  [suites]
  (let [cs (filterv (complement sealed/hybrid-suite?) (or suites sealed/default-crypto-suites))]
    (if (seq cs)
      cs
      [sealed/suite-v1-aes256gcm sealed/suite-v1-chacha20poly1305])))

(defn exec-rendezvous-offer
  "Phase 1 introduction: Caller initiates two-phase rendezvous offer header,
   withholding ephemeral X25519 key until callee DeliveryAck voucher is returned."
  [state cmd-map privkey-bytes]
  (let [callee-target (or (get cmd-map "callee") (get cmd-map "to")
                          (:callee cmd-map) (:to cmd-map))
        resolved (common/resolve-counterparty state callee-target)]
    (if-not (:ok? resolved)
      {:state state
       :response {"ok" false "error" (:error resolved)}
       :net-envelopes []
       :stdout-events []}
      (let [econ? (get state :economy-enabled? true)
            floor (common/effective-signaling-burn-floor state)
            default-burn (if econ? (max floor 500) 0)
            raw-burn (or (get cmd-map "burn") (:burn cmd-map))
            parsed-burn (if (some? raw-burn) (common/parse-long-safe raw-burn :invalid) default-burn)]
        (cond
          (or (= parsed-burn :invalid) (neg? parsed-burn))
          {:state state
           :response {"ok" false "error" "invalid-burn"}
           :net-envelopes []
           :stdout-events []}

          (and (pos? floor) (< parsed-burn floor))
          {:state state
           :response {"ok" false "error" "burn-below-floor"}
           :net-envelopes []
           :stdout-events []}

          :else
          (let [callee (:pubkey resolved)
                pname (:petname resolved)
                burn-amt parsed-burn
                topic (str (or (get cmd-map "topic") (:topic cmd-map) ""))
                default-home (or (first (keys (get-in state [:bootstrap :nodes]))) :node1)
                home-node (name (or (get cmd-map "home_node") (get cmd-map "home-node")
                                    (:home_node cmd-map) (:home-node cmd-map)
                                    default-home))
                text (or (get cmd-map "text") (:text cmd-map))
                caller (:pubkey state)
                kp-eph (sealed/generate-x25519-keypair)
                caller-x25519-pub (basalt/bytes->hex (:public kp-eph))
                session-id (hub-msg/compute-session-id caller callee caller-x25519-pub)
                epoch (:epoch state)
                active-dac (when-let [d (:dac state)]
                             (when (and (:ok? (hub-econ/verify-dac d {:expected-agent-pubkey caller
                                                                      :current-epoch epoch
                                                                      :revoked-dac-ids (:revoked-dacs state)}))
                                        (let [sc (set (map name (:scopes d)))]
                                          (or (contains? sc "offer") (contains? sc "rendezvous"))))
                               d))
                dac-id (when active-dac (or (:dac-id active-dac) (get active-dac "dac_id")))
                suites (rendezvous-classical-suites (:crypto-suites state))
                sub-id (str (or (:subnet-id state) config/default-network-uri))
                net-uri (resolve-offer-network-uri state)
                offer-hash (compute-offer-hash (cond-> {:session-id session-id
                                                        :caller caller
                                                        :callee callee
                                                        :caller-ephemeral-pub caller-x25519-pub
                                                        :epoch epoch
                                                        :price burn-amt
                                                        :burn burn-amt
                                                        :home-node home-node
                                                        :crypto-suites suites
                                                        :dac active-dac
                                                        :subnet-id sub-id}
                                                 net-uri (assoc :network-uri net-uri)))
                header-str (canonical-rendezvous-header-str caller callee offer-hash epoch burn-amt topic home-node dac-id suites)
                sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes header-str)))
                wire-payload (cond-> {:protocol-version common/current-wire-version
                                      :wire-format common/current-wire-format
                                      :subnet-id sub-id
                                      :bitecho/type :rendezvous-offer-header
                                      :type :rendezvous-offer-header
                                      :caller caller
                                      :callee callee
                                      :offer-hash offer-hash
                                      :epoch epoch
                                      :burn burn-amt
                                      :topic topic
                                      :home-node home-node
                                      :crypto-suites suites
                                      :signature sig-hex}
                               net-uri (assoc :network-uri net-uri)
                               active-dac (assoc :dac active-dac))
                gossip-env (assoc (common/build-gossip-envelope caller privkey-bytes (common/freeze-payload wire-payload) burn-amt)
                                  :subnet-id sub-id)
                outbound-entry {:offer-hash offer-hash
                                :session-id session-id
                                :caller caller
                                :callee callee
                                :caller-x25519-priv (:private kp-eph)
                                :caller-x25519-pub caller-x25519-pub
                                :crypto-suites suites
                                :initial-text text
                                :epoch epoch
                                :burn burn-amt
                                :topic topic
                                :home-node home-node
                                :dac active-dac}
                new-state (-> state
                              (assoc-in [:outbound-rendezvous offer-hash] outbound-entry)
                              (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt))]
            {:state new-state
             :response (cond-> {"ok" true
                                "offer_hash" offer-hash
                                "session_id" session-id
                                "caller" caller
                                "callee" callee
                                "burn" burn-amt}
                         pname (assoc "callee_petname" pname "peer_petname" pname))
             :net-envelopes [gossip-env]
             :stdout-events []}))))))

(defn- callee-issue-rendezvous-ack
  "Pure helper for Callee accepting an offer header, signing a DeliveryAck voucher,
   generating ephemeral X25519 key, and creating the :rendezvous-ack-voucher wire envelope."
  [state pending-header privkey-bytes]
  (let [caller (:caller pending-header)
        callee (:callee pending-header)
        offer-hash (:offer-hash pending-header)
        epoch (max (long (or (:epoch state) 0)) (long (or (:epoch pending-header) 0)))
        sub-id (str (or (:subnet-id pending-header) (:subnet-id state) "global"))
        home-node (rendezvous/normalize-home-node
                   (or (:home-node pending-header)
                       (get-in state [:rendezvous-policy :home-node])
                       "default-home"))
        p-b (long (or (get-in state [:rendezvous-policy :price]) 10))
        seq-key [home-node epoch]
        curr-seq (long (get-in state [:voucher-seqs seq-key] 0))
        next-seq (inc curr-seq)
        cumulative-debit (* next-seq p-b)
        signed-ack (rendezvous/create-delivery-ack privkey-bytes callee home-node epoch offer-hash next-seq cumulative-debit)
        kp-callee (sealed/generate-x25519-keypair)
        callee-x25519-pub (basalt/bytes->hex (:public kp-callee))
        has-caller-suites? (boolean (seq (:crypto-suites pending-header)))
        selected-suite (if has-caller-suites?
                         (or (when-not (sealed/hybrid-suite? (:selected-suite pending-header))
                               (:selected-suite pending-header))
                             (:selected-suite (sealed/negotiate-crypto-suite
                                               (:crypto-suites pending-header)
                                               (rendezvous-classical-suites (:crypto-suites state))))
                             sealed/suite-v1-aes256gcm)
                         sealed/suite-v1-chacha20poly1305)
        ack-str (canonical-rendezvous-ack-str caller callee offer-hash callee-x25519-pub epoch (:signature signed-ack)
                                              (when has-caller-suites? selected-suite))
        sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes ack-str)))
        ack-payload (cond-> {:protocol-version common/current-wire-version
                             :wire-format common/current-wire-format
                             :subnet-id sub-id
                             :bitecho/type :rendezvous-ack-voucher
                             :type :rendezvous-ack-voucher
                             :caller caller
                             :callee callee
                             :offer-hash offer-hash
                             :callee-x25519 callee-x25519-pub
                             :epoch epoch
                             :delivery-ack (reduce-kv assoc {} signed-ack)
                             :signature sig-hex}
                      has-caller-suites? (assoc :selected-suite selected-suite))
        gossip-env (common/build-gossip-envelope callee privkey-bytes (common/freeze-payload ack-payload) 500 sub-id)
        accept-entry {:callee-x25519-priv (:private kp-callee)
                      :callee-x25519-pub callee-x25519-pub
                      :caller caller
                      :callee callee
                      :epoch epoch
                      :selected-suite selected-suite
                      :delivery-ack (reduce-kv assoc {} signed-ack)
                      :header pending-header}
        new-state (-> state
                      (update :pending-rendezvous dissoc offer-hash)
                      (assoc-in [:pending-rendezvous-accepts offer-hash] accept-entry)
                      (assoc-in [:voucher-seqs seq-key] next-seq))]
    {:state new-state
     :signed-ack signed-ack
     :callee-x25519 callee-x25519-pub
     :next-seq next-seq
     :cumulative-debit cumulative-debit
     :net-envelopes [gossip-env]}))

(defn exec-rendezvous-accept
  "Explicit Callee accept command for a pending rendezvous offer header."
  [state cmd-map privkey-bytes]
  (let [oh (or (get cmd-map "offer_hash") (get cmd-map "offer-hash")
               (:offer_hash cmd-map) (:offer-hash cmd-map))
        from-target (or (get cmd-map "from") (get cmd-map "caller")
                        (:from cmd-map) (:caller cmd-map))
        pending-header (cond
                         (and oh (contains? (:pending-rendezvous state) oh))
                         (get-in state [:pending-rendezvous oh])

                         from-target
                         (let [res (common/resolve-counterparty state from-target)]
                           (when (:ok? res)
                             (some (fn [[_ h]] (when (= (common/normalize-pubkey-hex (:caller h))
                                                        (common/normalize-pubkey-hex (:pubkey res)))
                                                 h))
                                   (:pending-rendezvous state))))
                         :else nil)]
    (if-not pending-header
      {:state state
       :response {"ok" false "error" "rendezvous-offer-not-found"}
       :net-envelopes []
       :stdout-events []}
      (let [ack-res (callee-issue-rendezvous-ack state pending-header privkey-bytes)
            caller (:caller pending-header)
            caller-pname (common/pubkey->petname state caller)]
        {:state (:state ack-res)
         :response (cond-> {"ok" true
                            "offer_hash" (:offer-hash pending-header)
                            "caller" caller
                            "callee" (:callee pending-header)
                            "seq" (:next-seq ack-res)
                            "cumulative_debit" (:cumulative-debit ack-res)}
                     caller-pname (assoc "caller_petname" caller-pname "peer_petname" caller-pname))
         :net-envelopes (:net-envelopes ack-res)
         :stdout-events []}))))

(defn exec-offer
  "Creates a signed sealed-channel offer (classical X25519 or PQC hybrid ML-KEM-768)."
  ([state cmd-map privkey-bytes]
   (exec-offer state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [resolved-sid (hub-msg/resolve-session-id state cmd-map :active)]
     (cond
       (and (map? resolved-sid) (false? (:ok? resolved-sid)))
       {:state state
        :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)}
        :net-envelopes []
        :stdout-events []}

       :else
       (let [callee-target (or (when (and (string? resolved-sid) (get-in state [:sessions resolved-sid]))
                                 (:peer (get-in state [:sessions resolved-sid])))
                               (get cmd-map "callee") (get cmd-map "peer") (get cmd-map "to")
                               (:callee cmd-map) (:peer cmd-map) (:to cmd-map))
             resolved (common/resolve-counterparty state callee-target)]
         (if-not (:ok? resolved)
           {:state state
            :response {"ok" false "error" (:error resolved)}
            :net-envelopes []
            :stdout-events []}
           (let [raw-price (or (get cmd-map "price") (:price cmd-map))
                 raw-burn (or (get cmd-map "burn") (:burn cmd-map))
                 burn-floor (common/effective-signaling-burn-floor state)
                 parsed-price (if (some? raw-price) (common/parse-long-safe raw-price :invalid) 0)
                 parsed-burn (if (some? raw-burn) (common/parse-long-safe raw-burn :invalid) (max 500 burn-floor))]
             (cond
               (or (= parsed-price :invalid) (< parsed-price 0)
                   (= parsed-burn :invalid) (< parsed-burn 0))
               {:state state
                :response {"ok" false "error" "invalid-numeric-parameter"}
                :net-envelopes []
                :stdout-events []}

               (and (pos? burn-floor) (< (long parsed-burn) burn-floor))
               {:state state
                :response {"ok" false "error" "burn-below-floor" "required_floor" burn-floor}
                :net-envelopes []
                :stdout-events []}

               :else
               (let [callee (:pubkey resolved)
                     pname (:petname resolved)
                     price parsed-price
                     default-home (or (first (keys (get-in state [:bootstrap :nodes]))) :node1)
                     home-node (name (or (get cmd-map "home_node") (:home_node cmd-map) default-home))
                     burn-amt parsed-burn
                     caller (:pubkey state)
                     acct (:account state)
                     has-bal? (and (map? acct) (or (some? (:spendable acct)) (some? (:balance acct))))
                     spendable (when has-bal? (max 0 (long (common/parse-long-safe (or (:spendable acct) (:balance acct)) 0))))
                     needs-faucet? (and (pos? burn-amt) has-bal? (< spendable burn-amt))
                     shortfall (when needs-faucet? (- burn-amt spendable))
                     gross-amt (when shortfall (hub-econ/gross-up-vault-dac-draw shortfall))
                     net-credit (when gross-amt (- gross-amt (escrow/calculate-escrow-settlement-take gross-amt)))
                     faucet-rec (when (and needs-faucet? privkey-bytes gross-amt)
                                  (hub-econ/find-eligible-faucet-spend-dac state gross-amt))]
                 (cond
                   (and needs-faucet? faucet-rec)
                  ;; 2-phase submit (BUG-FAUCET-SPEND-DAC H2): emit ONLY the grossed-up
                  ;; :vault-spend-dac-spend draw now so validators credit :ledger before the
                  ;; caller retries `offer` (avoids same-block gossip admission rejection).
                   (let [draw (hub-econ/build-faucet-vault-draw
                               state
                               {:dac-id (:dac-id faucet-rec)
                                :vault-id (:vault-id faucet-rec)
                                :recip-pk caller
                                :amount gross-amt
                                :holder-priv privkey-bytes
                                :privkey-bytes privkey-bytes
                                :opts opts})
                         diag {:fx/type :fx/diagnose
                               :reason :faucet-draw-submitted-retry-after-sync
                               :dac-id (:dac-id faucet-rec)
                               :shortfall shortfall
                               :gross-amount gross-amt
                               :estimated-net-credit net-credit}]
                     {:state (common/bump-diag (:state draw) :faucet-draw-submitted-retry-after-sync)
                      :response {"ok" false
                                 "error" "faucet-draw-submitted-retry-after-sync"
                                 "faucet_draw_submitted" true
                                 "retry_after_sync" true
                                 "faucet_dac_id" (:dac-id faucet-rec)
                                 "faucet_vault_id" (:vault-id faucet-rec)
                                 "shortfall" shortfall
                                 "gross_amount" gross-amt
                                 "estimated_net_credit" net-credit}
                      :effects [diag]
                      :net-envelopes [(:envelope draw)]
                      :stdout-events []})

                   needs-faucet?
                   (let [diag {:fx/type :fx/diagnose
                               :reason :insufficient-funds
                               :required-burn burn-amt
                               :spendable spendable
                               :shortfall shortfall
                               :required-gross-draw gross-amt}]
                     {:state (common/bump-diag state :insufficient-funds)
                      :response {"ok" false
                                 "error" "insufficient-funds"
                                 "required_burn" burn-amt
                                 "spendable" spendable
                                 "shortfall" shortfall
                                 "required_gross_draw" gross-amt}
                      :effects [diag]
                      :net-envelopes []
                      :stdout-events []})

                   :else
                   (let [epoch (:epoch state)
                         explicit-offer-nonce (or (get cmd-map "offer_nonce")
                                                  (:offer-nonce cmd-map)
                                                  (:offer-nonce opts))
                         offer-nonce (if (and (string? explicit-offer-nonce) (not (str/blank? explicit-offer-nonce)))
                                       explicit-offer-nonce
                                       (crypto/sha256-hex
                                        (fressian/encode ["bitecho-offer-nonce-v1"
                                                          caller callee epoch
                                                          (count (:sessions state))
                                                          (long (:offer-seq state 0))
                                                          (long (:now-ms opts 0))])))
                         kp-eph (if privkey-bytes
                                  (sealed/derive-offer-x25519-keypair privkey-bytes offer-nonce caller callee)
                                  (sealed/generate-x25519-keypair))
                         eph-pub-hex (basalt/bytes->hex (:public kp-eph))
                         session-id (hub-msg/compute-session-id caller callee eph-pub-hex)
                         active-dac (when-let [d (:dac state)]
                                      (when (:ok? (hub-econ/verify-dac d {:expected-agent-pubkey (:pubkey state)
                                                                          :current-epoch epoch
                                                                          :revoked-dac-ids (:revoked-dacs state)
                                                                          :required-scope "offer"}))
                                        d))
                         raw-suites (or (seq (:crypto-suites state)) sealed/default-crypto-suites)
                         suites (if (true? (:require-pqc? state))
                                  (let [hyb (filterv sealed/hybrid-suite? raw-suites)]
                                    (if (seq hyb)
                                      hyb
                                      (filterv sealed/hybrid-suite? sealed/default-crypto-suites)))
                                  (vec raw-suites))
                         hybrid-offered? (boolean (some sealed/hybrid-suite? suites))
                         kem-kp (when hybrid-offered?
                                  (if (and offer-nonce privkey-bytes)
                                    (sealed/derive-offer-mlkem768-keypair privkey-bytes offer-nonce caller callee)
                                    (pqc/mlkem768-keygen (pqc/default-mlkem768-provider))))
                         sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id state) config/default-network-uri))
                         net-uri (resolve-offer-network-uri state)
                         offer-hash (compute-offer-hash (cond-> {:session-id session-id
                                                                 :caller caller
                                                                 :callee callee
                                                                 :caller-ephemeral-pub eph-pub-hex
                                                                 :epoch epoch
                                                                 :price price
                                                                 :home-node home-node
                                                                 :crypto-suites suites
                                                                 :dac active-dac
                                                                 :subnet-id sub-id}
                                                          net-uri (assoc :network-uri net-uri)))
                         sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes offer-hash)))
                         caller-mlkem-ek (when (and hybrid-offered? (:ok? kem-kp))
                                           (basalt/bytes->hex (:public-key kem-kp)))
                         caller-mlkem-sig (when caller-mlkem-ek
                                            (basalt/bytes->hex (crypto/sign privkey-bytes
                                                                            (fressian/utf8->bytes (str offer-hash "|" caller-mlkem-ek)))))]
                     (if (and hybrid-offered? (not (:ok? kem-kp)))
                       {:state (common/bump-diag state :pqc-offer-kem-invalid)
                        :response {"ok" false "error" "pqc-kem-keygen-failed"}
                        :net-envelopes []
                        :stdout-events []}
                       (let [offer-payload (cond-> {:protocol-version common/current-wire-version
                                                    :wire-format common/current-wire-format
                                                    :subnet-id sub-id
                                                    :bitecho/type :channel-offer
                                                    :session-id session-id
                                                    :caller caller
                                                    :callee callee
                                                    :caller-ephemeral-pub eph-pub-hex
                                                    :epoch epoch
                                                    :price price
                                                    :home-node home-node
                                                    :crypto-suites suites
                                                    :offer-hash offer-hash
                                                    :burn burn-amt
                                                    :signature sig-hex}
                                             net-uri (assoc :network-uri net-uri)
                                             active-dac (assoc :dac active-dac)
                                             caller-mlkem-ek (assoc :caller-mlkem-ek caller-mlkem-ek
                                                                    :caller-mlkem-sig caller-mlkem-sig))
                             outer-sub (if (pos? (long burn-amt)) "*" sub-id)
                             gossip-env (common/build-gossip-envelope caller privkey-bytes (common/freeze-payload offer-payload) burn-amt outer-sub)
                             header-event {:type :receive-offer-header
                                           :subnet-id sub-id
                                           :caller caller
                                           :callee callee
                                           :home-node home-node
                                           :epoch epoch
                                           :price price
                                           :offer-hash offer-hash
                                           :session-id session-id}
                             header-env (common/wrap-agent-event header-event caller privkey-bytes nil opts)
                             session-entry (cond-> {:session-id session-id
                                                    :subnet-id sub-id
                                                    :peer callee
                                                    :role :initiator
                                                    :state "offered"
                                                    :tx-seq 0
                                                    :epoch epoch
                                                    :crypto-suites suites
                                                    :ephemeral-pub (:public kp-eph)
                                                    :ephemeral-priv (:private kp-eph)
                                                    :offer-nonce offer-nonce
                                                    :price price
                                                    :home-node home-node
                                                    :offer-hash offer-hash}
                                             (and hybrid-offered? (:ok? kem-kp))
                                             (assoc :ephemeral-kem-dk (:private-key kem-kp)))
                             new-state (cond-> (-> state
                                                   (assoc-in [:sessions session-id] session-entry)
                                                   (update :offer-seq (fnil inc 0))
                                                   (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt))
                                         (and (pos? burn-amt) (some? (get-in state [:account :spendable])))
                                         (update-in [:account :spendable] - burn-amt))]
                         {:state new-state
                          :response (cond-> {"ok" true
                                             "session_id" session-id
                                             "state" "offered"
                                             "callee" callee
                                             "price" price
                                             "burn" burn-amt}
                                      pname (assoc "callee_petname" pname "peer_petname" pname))
                          :net-envelopes [header-env gossip-env]
                          :stdout-events []})))))))))))))

(defn exec-accept
  "Accepts a pending sealed-channel offer and derives session keys."
  [state cmd-map privkey-bytes]
  (let [session-id (resolve-accept-session-id state cmd-map)]
    (cond
      (contains? (:sessions state) session-id)
      {:state (update state :pending-offers dissoc session-id)
       :response {"ok" false "error" "session-already-exists"}
       :net-envelopes []
       :stdout-events []}

      (not (get-in state [:pending-offers session-id]))
      {:state state :response {"ok" false "error" "offer-not-found"} :net-envelopes [] :stdout-events []}

      :else
      (let [offer (get-in state [:pending-offers session-id])
            caller (:caller offer)
            caller-pname (common/pubkey->petname state caller)
            require-pqc? (boolean (:require-pqc? state))
            has-caller-suites? (boolean (seq (:crypto-suites offer)))
            selected-suite (if has-caller-suites?
                             (or (when (and (:selected-suite offer)
                                            (or (not require-pqc?)
                                                (sealed/hybrid-suite? (:selected-suite offer))))
                                   (:selected-suite offer))
                                 (:selected-suite (sealed/negotiate-crypto-suite
                                                   (:crypto-suites offer)
                                                   (or (:crypto-suites state) sealed/default-crypto-suites)
                                                   {:require-pqc? require-pqc?}))
                                 (when-not require-pqc? sealed/suite-v1-aes256gcm))
                             (when-not require-pqc? sealed/suite-v1-chacha20poly1305))
            hybrid-selected? (and (some? selected-suite) (sealed/hybrid-suite? selected-suite))]
        (if (and require-pqc? (not hybrid-selected?))
          {:ok? false
           :state (common/bump-diag state :pqc-suite-required-rejected)
           :response {"ok" false "error" "pqc-suite-required" "session_id" session-id}
           :effects [{:fx/type :fx/diagnose :reason :pqc-suite-required :session-id session-id}]
           :net-envelopes []
           :stdout-events []}
          (let [kp-resp (sealed/generate-x25519-keypair)
                caller-eph (basalt/hex->bytes (:caller-ephemeral-pub offer))
                kem-enc (when hybrid-selected?
                          (let [ek-hex (:caller-mlkem-ek offer)
                                ek-bytes (when (and (string? ek-hex) (= (* 2 pqc/mlkem768-ek-bytes) (count ek-hex)))
                                           (try (basalt/hex->bytes ek-hex) (catch #?(:clj Exception :cljs :default) _ nil)))]
                            (if ek-bytes
                              (pqc/mlkem768-encapsulate (pqc/default-mlkem768-provider) ek-bytes)
                              {:ok? false :error :pqc-kem-invalid-key})))
                keys-res (if hybrid-selected?
                           (if (:ok? kem-enc)
                             (sealed/derive-hybrid-session-keys (:private kp-resp) caller-eph (:shared-secret kem-enc) session-id :responder)
                             {:ok? false :error (:error kem-enc)})
                           (let [shared-sec (sealed/x25519-shared-secret (:private kp-resp) caller-eph)]
                             (assoc (sealed/derive-channel-keys shared-sec session-id :responder) :ok? true)))]
            (if-not (:ok? keys-res)
              {:state (common/bump-diag state :pqc-accept-kem-failed)
               :response {"ok" false "error" "pqc-accept-kem-failed"}
               :net-envelopes []
               :stdout-events []}
              (let [keys keys-res
                    callee-mlkem-ct (when hybrid-selected?
                                      (basalt/bytes->hex (:ciphertext kem-enc)))
                    eph-pub-hex (basalt/bytes->hex (:public kp-resp))
                    epoch (long (or (:epoch offer) (:epoch state) 0))
                    burn-val (or (:burn offer) 500)
                    ack-res (rendezvous/process-offer-header
                             {:caller caller
                              :callee (:pubkey state)
                              :callee-privkey privkey-bytes
                              :offer {:epoch (:epoch offer)
                                      :home-node (:home-node offer)
                                      :offer-hash (:offer-hash offer)
                                      :price (:price offer)}
                              :home-node (:home-node offer)
                              :epoch (:epoch offer)
                              :offer-hash (:offer-hash offer)
                              :price (:price offer)
                              :burn burn-val
                              :seq 1
                              :min-burn (common/effective-signaling-burn-floor state)})
                    delivery-ack (reduce-kv assoc {} (:delivery-ack ack-res))
                    sig-input (cond
                                (and has-caller-suites? callee-mlkem-ct)
                                (str session-id "-" eph-pub-hex "|" selected-suite "|" callee-mlkem-ct)

                                has-caller-suites?
                                (str session-id "-" eph-pub-hex "|" selected-suite)

                                :else
                                (str session-id "-" eph-pub-hex))
                    sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes sig-input)))
                    sub-id (str (or (:subnet-id offer) (:subnet-id state) "global"))
                    burn-amt (if (get state :economy-enabled? true) 500 0)
                    accept-payload (cond-> {:protocol-version common/current-wire-version
                                            :wire-format common/current-wire-format
                                            :subnet-id sub-id
                                            :bitecho/type :channel-accept
                                            :session-id session-id
                                            :caller caller
                                            :callee (:pubkey state)
                                            :callee-ephemeral-pub eph-pub-hex
                                            :epoch epoch
                                            :delivery-ack delivery-ack
                                            :signature sig-hex}
                                     has-caller-suites? (assoc :selected-suite selected-suite)
                                     callee-mlkem-ct (assoc :callee-mlkem-ct callee-mlkem-ct))
                    outer-sub (if (and (pos? (long burn-amt)) (config/root-subnet-id? sub-id)) "*" sub-id)
                    gossip-env (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload accept-payload) burn-amt outer-sub)
                    session-entry {:session-id session-id
                                   :subnet-id sub-id
                                   :peer caller
                                   :role :responder
                                   :state "open"
                                   :tx-seq 0
                                   :acked-seq 0
                                   :rx-high-seq 0
                                   :contiguous-rx-seq 0
                                   :replays-deduped 0
                                   :outbox-evicted 0
                                   :outbox {}
                                   :outbox-order []
                                   :epoch epoch
                                   :suite selected-suite
                                   :tx-key (:tx-key keys)
                                   :rx-key (:rx-key keys)
                                   :replay-window (sealed/init-replay-window)}
                    new-state (-> state
                                  (update :pending-offers dissoc session-id)
                                  (assoc-in [:sessions session-id] session-entry))
                    event (cond-> {"event" "channel-opened" "session_id" session-id "peer" caller}
                            caller-pname (assoc "peer_petname" caller-pname))]
                {:state new-state
                 :response (cond-> {"ok" true "session_id" session-id "state" "open" "peer" caller
                                    "selected_suite" selected-suite}
                             caller-pname (assoc "peer_petname" caller-pname))
                 :net-envelopes [gossip-env]
                 :stdout-events [event]}))))))))

(defn- effective-session-wire-epoch [state session] (or (:epoch session) (:epoch state) 0))

(defn exec-p2p-offer
  "Builds a signed P2P WebRTC/UDP signaling offer for an open sealed session."
  [state cmd-map privkey-bytes]
  (let [resolved-sid (hub-msg/resolve-session-id state cmd-map :open)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

      (nil? resolved-sid)
      {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}

      :else
      (let [session-id resolved-sid
            session (get-in state [:sessions session-id])]
        (if-not (and session (= "open" (:state session)))
          {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}
          (let [sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id session) (:subnet-id state) "global"))
                transport (str (or (get cmd-map "transport") (:transport cmd-map) "udp"))
                explicit-cands-val (or (get cmd-map "candidates") (:candidates cmd-map)
                                       (get cmd-map "endpoint") (:endpoint cmd-map))
                explicit-cands? (and (some? explicit-cands-val)
                                     (if (string? explicit-cands-val) (not (str/blank? explicit-cands-val)) (seq explicit-cands-val)))
                raw-cands (if explicit-cands?
                            explicit-cands-val
                            (or (not-empty (get-in session [:p2p-meta :local-candidates]))
                                (not-empty (get-in session [:p2p-meta :preferred-candidates]))
                                (not-empty (get-in session [:p2p :local-candidates]))
                                (:default-p2p-candidates state [])))
                candidates (vec (map str (if (string? raw-cands)
                                           (remove str/blank? (str/split raw-cands #","))
                                           raw-cands)))
                ice-ufrag (str (or (get cmd-map "ice_ufrag") (get cmd-map "ice-ufrag") (:ice-ufrag cmd-map) (get-in state [:ice-creds :ufrag]) "ufrag"))
                ice-pwd (str (or (get cmd-map "ice_pwd") (get cmd-map "ice-pwd") (:ice-pwd cmd-map) (get-in state [:ice-creds :pwd]) "pwd"))
                fp (str (or (get cmd-map "fingerprint") (:fingerprint cmd-map) (:fingerprint state) ""))
                epoch (effective-session-wire-epoch state session)
                now-ms (long (or (get cmd-map "now_ms") (get cmd-map "now-ms")
                                 (:now-ms cmd-map) (:now_ms cmd-map)
                                 0))
                signal-seq (or (when-let [s (or (get cmd-map "signal_seq") (get cmd-map "signal-seq")
                                                (:signal_seq cmd-map) (:signal-seq cmd-map))]
                                 (long s))
                               (inc (max (long (or (get-in session [:p2p-meta :local-signal-seq]) (get-in session [:p2p :local-signal-seq]) 0))
                                         now-ms)))
                sig-str (hub-msg/canonical-p2p-signal-str :offer session-id (:pubkey state) (:peer session) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes sig-str))
                sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
                p2p-open? (true? (get-in session [:p2p :connected?]))
                burn-floor (common/effective-signaling-burn-floor state)
                raw-burn (or (get cmd-map "burn") (:burn cmd-map))
                parsed-burn (if (some? raw-burn) (common/parse-long-safe raw-burn :invalid) nil)]
            (cond
              (= parsed-burn :invalid)
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (number? parsed-burn) (neg? (long parsed-burn)))
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (not p2p-open?) (number? parsed-burn) (pos? burn-floor) (< (long parsed-burn) burn-floor))
              {:state state :response {"ok" false "error" "burn-below-floor" "required_floor" burn-floor} :net-envelopes [] :stdout-events []}

              :else
              (let [burn-amt (cond
                               (some? parsed-burn) (long parsed-burn)
                               p2p-open? 0
                               :else burn-floor)
                    payload {:protocol-version common/current-wire-version
                             :wire-format common/current-wire-format
                             :subnet-id sub-id
                             :bitecho/type :p2p-offer
                             :type :p2p-offer
                             :session-id session-id
                             :sender (:pubkey state)
                             :recipient (:peer session)
                             :transport transport
                             :candidates candidates
                             :ice-ufrag ice-ufrag
                             :ice-pwd ice-pwd
                             :fingerprint fp
                             :epoch epoch
                             :signal-seq signal-seq
                             :signature sig-hex}
                    outer-sub (if (pos? (long burn-amt)) "*" sub-id)
                    raw-env (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload payload) (long burn-amt) outer-sub)
                    env (cond-> raw-env
                          p2p-open? (assoc :p2p-direct? true
                                           :p2p-peer (common/normalize-pubkey-hex (:peer session))
                                           :p2p-session-id session-id))
                    p2p-entry (merge (get session :p2p {})
                                     {:phase :offered
                                      :connected? false
                                      :force-redial? true
                                      :role :initiator
                                      :local-transport transport
                                      :local-candidates candidates
                                      :local-ice-ufrag ice-ufrag
                                      :local-ice-pwd ice-pwd
                                      :local-fingerprint fp
                                      :local-signal-seq signal-seq})
                    p2p-meta (merge (get session :p2p-meta {})
                                    (cond-> {:local-signal-seq signal-seq
                                             :preferred-transport transport
                                             :preferred-candidates candidates}
                                      explicit-cands? (assoc :local-candidates candidates)))
                    new-state (-> state
                                  (assoc-in [:sessions session-id :p2p] p2p-entry)
                                  (assoc-in [:sessions session-id :p2p-meta] p2p-meta))]
                {:state new-state
                 :response {"ok" true
                            "session_id" session-id
                            "peer" (:peer session)
                            "transport" transport
                            "candidates" candidates
                            "phase" "offered"
                            "connected" false
                            "burn" (long burn-amt)}
                 :net-envelopes [env]
                 :stdout-events []}))))))))

(defn exec-p2p-answer
  "Answers a peer P2P signaling offer and computes filtered remote dial candidates."
  [state cmd-map privkey-bytes]
  (let [resolved-sid (hub-msg/resolve-session-id state cmd-map :open)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

      (nil? resolved-sid)
      {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}

      :else
      (let [session-id resolved-sid
            session (get-in state [:sessions session-id])]
        (if-not (and session (= "open" (:state session)))
          {:state state :response {"ok" false "error" "session-not-open"} :net-envelopes [] :stdout-events []}
          (let [sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id session) (:subnet-id state) "global"))
                transport (str (or (get cmd-map "transport") (:transport cmd-map) (get-in session [:p2p :remote-transport]) "udp"))
                explicit-cands-val (or (get cmd-map "candidates") (:candidates cmd-map)
                                       (get cmd-map "endpoint") (:endpoint cmd-map))
                explicit-cands? (and (some? explicit-cands-val)
                                     (if (string? explicit-cands-val) (not (str/blank? explicit-cands-val)) (seq explicit-cands-val)))
                raw-cands (if explicit-cands?
                            explicit-cands-val
                            (or (not-empty (get-in session [:p2p-meta :local-candidates]))
                                (not-empty (get-in session [:p2p-meta :preferred-candidates]))
                                (not-empty (get-in session [:p2p :local-candidates]))
                                (:default-p2p-candidates state [])))
                parsed-cands (vec (map str (if (string? raw-cands)
                                             (remove str/blank? (str/split raw-cands #","))
                                             raw-cands)))
                remote-relay-cands (vec (distinct (filter hub-msg/shared-http-relay-candidate?
                                                          (concat (get-in session [:p2p :remote-candidates])
                                                                  (get-in session [:p2p-meta :remote-candidates])))))
                candidates (if explicit-cands?
                             parsed-cands
                             (let [no-connect (vec (remove hub-msg/connect-proxy-candidate? parsed-cands))]
                               (if (seq remote-relay-cands)
                                 (if (or (empty? no-connect) (every? hub-msg/private-or-mdns-candidate? no-connect))
                                   remote-relay-cands
                                   (vec (distinct (concat no-connect remote-relay-cands))))
                                 no-connect)))
                ice-ufrag (str (or (get cmd-map "ice_ufrag") (get cmd-map "ice-ufrag") (:ice-ufrag cmd-map) (get-in state [:ice-creds :ufrag]) "ufrag"))
                ice-pwd (str (or (get cmd-map "ice_pwd") (get cmd-map "ice-pwd") (:ice-pwd cmd-map) (get-in state [:ice-creds :pwd]) "pwd"))
                fp (str (or (get cmd-map "fingerprint") (:fingerprint cmd-map) (:fingerprint state) ""))
                epoch (effective-session-wire-epoch state session)
                now-ms (long (or (get cmd-map "now_ms") (get cmd-map "now-ms")
                                 (:now-ms cmd-map) (:now_ms cmd-map)
                                 0))
                signal-seq (or (when-let [s (or (get cmd-map "signal_seq") (get cmd-map "signal-seq")
                                                (:signal_seq cmd-map) (:signal-seq cmd-map))]
                                 (long s))
                               (inc (max (long (or (get-in session [:p2p-meta :local-signal-seq]) (get-in session [:p2p :local-signal-seq]) 0))
                                         now-ms)))
                sig-str (hub-msg/canonical-p2p-signal-str :answer session-id (:pubkey state) (:peer session) transport candidates ice-ufrag ice-pwd fp epoch signal-seq)
                sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes sig-str))
                sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
                p2p-open? (true? (get-in session [:p2p :connected?]))
                burn-floor (common/effective-signaling-burn-floor state)
                raw-burn (or (get cmd-map "burn") (:burn cmd-map))
                parsed-burn (if (some? raw-burn) (common/parse-long-safe raw-burn :invalid) nil)]
            (cond
              (= parsed-burn :invalid)
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (number? parsed-burn) (neg? (long parsed-burn)))
              {:state state :response {"ok" false "error" "invalid-numeric-parameter"} :net-envelopes [] :stdout-events []}

              (and (not p2p-open?) (number? parsed-burn) (pos? burn-floor) (< (long parsed-burn) burn-floor))
              {:state state :response {"ok" false "error" "burn-below-floor" "required_floor" burn-floor} :net-envelopes [] :stdout-events []}

              :else
              (let [burn-amt (cond
                               (some? parsed-burn) (long parsed-burn)
                               p2p-open? 0
                               :else burn-floor)
                    payload {:protocol-version common/current-wire-version
                             :wire-format common/current-wire-format
                             :subnet-id sub-id
                             :bitecho/type :p2p-answer
                             :type :p2p-answer
                             :session-id session-id
                             :sender (:pubkey state)
                             :recipient (:peer session)
                             :transport transport
                             :candidates candidates
                             :ice-ufrag ice-ufrag
                             :ice-pwd ice-pwd
                             :fingerprint fp
                             :epoch epoch
                             :signal-seq signal-seq
                             :signature sig-hex}
                    outer-sub (if (pos? (long burn-amt)) "*" sub-id)
                    raw-env (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload payload) (long burn-amt) outer-sub)
                    env (cond-> raw-env
                          p2p-open? (assoc :p2p-direct? true
                                           :p2p-peer (common/normalize-pubkey-hex (:peer session))
                                           :p2p-session-id session-id))
                    p2p-entry (merge (get session :p2p {})
                                     (if p2p-open?
                                       {:phase :open
                                        :connected? true
                                        :zero-burn? (boolean (get-in session [:p2p :zero-burn?] true))
                                        :role :responder
                                        :local-transport transport
                                        :local-candidates candidates
                                        :local-ice-ufrag ice-ufrag
                                        :local-ice-pwd ice-pwd
                                        :local-fingerprint fp
                                        :local-signal-seq signal-seq}
                                       {:phase :connecting
                                        :connected? false
                                        :zero-burn? false
                                        :role :responder
                                        :local-transport transport
                                        :local-candidates candidates
                                        :local-ice-ufrag ice-ufrag
                                        :local-ice-pwd ice-pwd
                                        :local-fingerprint fp
                                        :local-signal-seq signal-seq}))
                    p2p-meta (merge (get session :p2p-meta {})
                                    (cond-> {:local-signal-seq signal-seq
                                             :preferred-transport transport
                                             :preferred-candidates candidates}
                                      explicit-cands? (assoc :local-candidates candidates)))
                    raw-remote-cands (vec (or (get-in session [:p2p :remote-candidates])
                                              (get-in session [:p2p-meta :remote-candidates])
                                              []))
                    remote-ufrag (or (get-in session [:p2p :remote-ice-ufrag])
                                     (get-in session [:p2p-meta :remote-ice-ufrag]))
                    remote-pwd (or (get-in session [:p2p :remote-ice-pwd])
                                   (get-in session [:p2p-meta :remote-ice-pwd]))
                    remote-fp (or (get-in session [:p2p :remote-fingerprint])
                                  (get-in session [:p2p-meta :remote-fingerprint]))
                    remote-trans (or (get-in session [:p2p :remote-transport])
                                     (get-in session [:p2p-meta :remote-transport])
                                     transport)
                    {:keys [dialable fallback?]} (hub-msg/filter-p2p-remote-candidates candidates raw-remote-cands)
                    dialable-candidates dialable
                    updated-p2p-meta (merge p2p-meta
                                            (cond-> {}
                                              (seq raw-remote-cands) (assoc :remote-candidates raw-remote-cands)
                                              remote-ufrag (assoc :remote-ice-ufrag remote-ufrag)
                                              remote-pwd (assoc :remote-ice-pwd remote-pwd)
                                              remote-fp (assoc :remote-fingerprint remote-fp)
                                              remote-trans (assoc :remote-transport remote-trans)))
                    new-state (cond-> (-> state
                                          (assoc-in [:sessions session-id :p2p] p2p-entry)
                                          (assoc-in [:sessions session-id :p2p-meta] updated-p2p-meta))
                                fallback? (common/bump-diag :p2p-answer-candidate-self-filter-fallback)
                                p2p-open? (common/bump-diag :duplicate-p2p-answer-ignored))
                    force-dial? (boolean (or (get cmd-map "force_dial") (get cmd-map "force-dial")
                                             (:force_dial cmd-map) (:force-dial cmd-map)))
                    p2p-dial (when (and (seq dialable-candidates)
                                        (or (not p2p-open?) force-dial?))
                               {:session-id session-id
                                :peer (:peer session)
                                :role :responder
                                :transport transport
                                :local-candidates candidates
                                :remote-candidates dialable-candidates
                                :remote-ice-ufrag remote-ufrag
                                :remote-ice-pwd remote-pwd
                                :remote-fingerprint remote-fp})]
                {:state new-state
                 :response {"ok" true
                            "session_id" session-id
                            "peer" (:peer session)
                            "transport" transport
                            "candidates" candidates
                            "phase" (if p2p-open? "open" "connecting")
                            "connected" (if p2p-open? true false)
                            "burn" (long burn-amt)}
                 :net-envelopes [env]
                 :stdout-events []
                 :effects (if p2p-dial [(common/stream-dial-fx p2p-dial)] [])}))))))))

(def eviction-reasons
  "Closed enum of Pillar 2 outbox eviction reasons."
  #{:retries-exhausted :epoch-skew :session-not-open
    :mesh-disconnected :capacity-overflow :expired :rollback-collision})

(defn record-eviction
  "Pure helper (Pillar 1 & 2): increments `[:delivery-telemetry :evicted-by-reason reason]`,
   `[:diagnostics :outbox-evicted]`, and appends an `:evicted` entry to the ring buffer."
  [state reason meta]
  (let [norm-reason (if (contains? eviction-reasons reason) reason :expired)
        entry (merge {:kind :direct
                      :state :evicted
                      :reason norm-reason}
                     (when (map? meta) meta))]
    (-> state
        (update-in [:delivery-telemetry :evicted-by-reason norm-reason] (fnil inc 0))
        (common/bump-diag :outbox-evicted)
        (hub-msg/append-delivery-ring-entry entry))))

(defn retransmit-unacked-outbox
  "Pure helper. Collects unacknowledged outbox entries for session `sid` in oldest-first order.
   If rto-ms is positive, filters to entries where (now-ms - last-sent-ms) >= rto-ms.
   If rto-ms is 0 or nil (e.g. on reconnect), retransmits all unacked outbox entries.
   When all transports are disconnected (`:connected? false` and P2P closed), pauses retry aging
   so entries do not burn retries while offline.
   When an entry has >= 5 retries, evicts it from :outbox, records `:retries-exhausted` in
   `delivery-telemetry`, increments `:outbox-evicted` diagnostic, and emits an actionable event.
   Returns {:state updated-state :net-envelopes retransmitted-envs :stdout-events evts :count count}."
  ([state sid]
   (retransmit-unacked-outbox state sid 0 0 nil nil))
  ([state sid now-ms rto-ms]
   (retransmit-unacked-outbox state sid now-ms rto-ms nil nil))
  ([state sid now-ms rto-ms privkey-bytes]
   (retransmit-unacked-outbox state sid now-ms rto-ms privkey-bytes nil))
  ([state sid now-ms rto-ms privkey-bytes opts]
   (let [sess (get-in state [:sessions sid])
         p2p-open? (true? (get-in sess [:p2p :connected?]))
         all-disconnected? (and (false? (:connected? state)) (not p2p-open?))]
     (cond
       (not sess)
       {:state state :net-envelopes [] :stdout-events [] :count 0}

       all-disconnected?
       {:state state :net-envelopes [] :stdout-events [] :count 0 :paused? true}

       :else
       (let [outbox-raw (get sess :outbox {})
             outbox (if (map? outbox-raw)
                      outbox-raw
                      (into {} (map (fn [e] [(:seq e) e])) outbox-raw))
             order (get sess :outbox-order (vec (sort (keys outbox))))
             now (long (or now-ms 0))
             rto (when rto-ms (long rto-ms))
             sorted-entries (mapv (fn [sq] (get outbox sq)) (sort order))
             initial-acc {:outbox outbox
                          :order order
                          :retransmit-envs []
                          :events []
                          :evicted-entries []
                          :evicted-count 0}
             res (reduce
                  (fn [acc entry]
                    (if-not entry
                      acc
                      (let [sq (:seq entry)
                            retries (long (or (:retries entry) 0))
                            last-sent (long (or (:last-sent-ms entry) (:created-ms entry) (:sent-at-ms entry) 0))
                            eligible? (or (nil? rto) (<= rto 0) (>= (- now last-sent) rto))]
                        (if-not eligible?
                          acc
                          (if (>= retries 5)
                            ;; Evict from outbox after 5 retries
                            (let [msg-id (or (:msg-id entry) (get-in entry [:gossip-env :event :message-id]) "")
                                  evict-evt {"event" "outbox-evicted"
                                             :event "outbox-evicted"
                                             "session_id" sid
                                             :session_id sid
                                             "seq" sq
                                             :seq sq
                                             "msg_id" msg-id
                                             :msg_id msg-id
                                             "reason" "retries-exhausted"
                                             :reason "retries-exhausted"
                                             "retries" retries
                                             :retries retries}]
                              (-> acc
                                  (update :outbox dissoc sq)
                                  (update :order (fn [ord] (filterv #(not= % sq) ord)))
                                  (update :events conj evict-evt)
                                  (update :evicted-entries conj {:msg-id msg-id :session-id sid :seq sq :ts-ms now})
                                  (update :evicted-count inc)))
                            ;; Retransmit entry (< 5 retries)
                            (let [raw-env (or (:gossip-env entry) (:env entry))
                                  fallback-burn? (and (not p2p-open?)
                                                      privkey-bytes
                                                      (:msg-payload entry)
                                                      (zero? (long (or (:burn entry) 0)))
                                                      (get state :economy-enabled? true))
                                  fallback-burn (when fallback-burn?
                                                  (max 100 (common/effective-signaling-burn-floor state)))
                                  env (cond
                                        (and p2p-open? (:msg-payload entry) raw-env)
                                        (assoc raw-env
                                               :p2p-direct? true
                                               :p2p-peer (common/normalize-pubkey-hex (:peer sess))
                                               :p2p-session-id sid)

                                        fallback-burn?
                                        (common/build-gossip-envelope
                                         (:pubkey state)
                                         privkey-bytes
                                         (common/freeze-payload (:msg-payload entry))
                                         fallback-burn
                                         (str (or (:subnet-id state) "global")))

                                        (map? raw-env)
                                        (dissoc raw-env :p2p-direct? :p2p-peer :p2p-session-id)

                                        :else
                                        raw-env)
                                  updated-entry (cond-> (assoc entry
                                                               :retries (inc retries)
                                                               :last-sent-ms now
                                                               :sent-at-ms now)
                                                  (map? env) (assoc :gossip-env env)
                                                  fallback-burn? (assoc :burn fallback-burn))]
                              (-> acc
                                  (assoc-in [:outbox sq] updated-entry)
                                  (update :retransmit-envs conj env))))))))
                  initial-acc
                  sorted-entries)
             st' (-> state
                     (assoc-in [:sessions sid :outbox] (:outbox res))
                     (assoc-in [:sessions sid :outbox-order] (vec (:order res))))
             p2p-disconn-evt (when (and (pos? (:evicted-count res)) p2p-open?)
                               {"event" "p2p-disconnected"
                                :event "p2p-disconnected"
                                "session_id" sid
                                :session_id sid
                                "peer" (common/normalize-pubkey-hex (:peer sess))
                                :peer (common/normalize-pubkey-hex (:peer sess))
                                "reason" "ack-timeout"
                                :reason "ack-timeout"})
             all-events (cond-> (:events res)
                          p2p-disconn-evt (conj p2p-disconn-evt))
             st'' (if (pos? (:evicted-count res))
                    (let [st-rec (reduce (fn [s ev-meta]
                                           (record-eviction s :retries-exhausted ev-meta))
                                         (update-in st' [:sessions sid :outbox-evicted] (fnil + 0) (:evicted-count res))
                                         (:evicted-entries res))]
                      (cond-> st-rec
                        p2p-open?
                        (-> (assoc-in [:sessions sid :p2p :connected?] false)
                            (assoc-in [:sessions sid :p2p :zero-burn?] false)
                            (assoc-in [:sessions sid :p2p :phase] :closed)
                            (assoc-in [:sessions sid :p2p :error] "ack-timeout")
                            (assoc-in [:sessions sid :p2p-meta :reconnect-needed?] true))))
                    st')
             st-final (if (seq all-events)
                        (if-let [enq-fn (:enqueue-actionable-events-fn opts)]
                          (enq-fn st'' all-events)
                          (common/enqueue-actionable-events
                           st'' all-events
                           (when (and (number? now-ms) (pos? (long now-ms))) (long now-ms))))
                        st'')]
         {:state st-final
          :net-envelopes (vec (remove nil? (:retransmit-envs res)))
          :stdout-events all-events
          :count (count (:retransmit-envs res))})))))

(defn exec-retransmit-outbox
  "Retransmits unacknowledged outbox envelopes for a target session."
  ([state cmd-map]
   (exec-retransmit-outbox state cmd-map nil nil))
  ([state cmd-map privkey-bytes]
   (exec-retransmit-outbox state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [resolved-sid (hub-msg/resolve-session-id state cmd-map :active)
         now-ms (long (or (:now-ms cmd-map) (get cmd-map "now_ms") (:epoch state 0)))
         rto-ms (long (or (:rto-ms cmd-map) (get cmd-map "rto_ms") 0))]
     (cond
       (and (map? resolved-sid) (false? (:ok? resolved-sid)))
       {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

       (nil? resolved-sid)
       {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}

       :else
       (let [sid resolved-sid
             res (retransmit-unacked-outbox state sid now-ms rto-ms privkey-bytes opts)]
         {:state (:state res)
          :response {"ok" true "session_id" sid "retransmitted_count" (:count res)}
          :net-envelopes (:net-envelopes res)
          :stdout-events (:stdout-events res)})))))

(defn prepare-send
  "Pure two-phase sealed send preparation (BIP-020 Catch 1).
   Requires explicit wall-clock `now_ms` (never falls back to `:epoch`).
   NEVER returns `ok: true` or `mesh_submitted: true` prior to shell transport confirmation via
   `commit-delivery-outcome`."
  [state cmd-map privkey-bytes]
  (let [resolved-sid (hub-msg/resolve-session-id state cmd-map :open)]
    (cond
      (and (map? resolved-sid) (false? (:ok? resolved-sid)))
      {:ok? false
       :state state
       :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)
                  "mesh_submitted" false "p2p" false "peers_targeted" 0}
       :net-envelopes []
       :stdout-events []}

      (nil? resolved-sid)
      (let [err (errors/canonical-error :session-not-open {:reason "no-open-session"})
            st-err (-> state
                       (record-eviction :session-not-open {:ts-ms (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))})
                       (errors/record-error-diagnostic err))]
        {:ok? false
         :state st-err
         :response (errors/canonical-error->wire err {"mesh_submitted" false "p2p" false "peers_targeted" 0})
         :effects [(errors/diagnose-effect err)]
         :net-envelopes []
         :stdout-events []})

      :else
      (let [session-id resolved-sid
            session (get-in state [:sessions session-id])]
        (cond
          (not (and session (= "open" (:state session))))
          (let [err (errors/canonical-error :session-not-open {:session-id session-id})
                st-err (-> state
                           (record-eviction :session-not-open {:session-id session-id
                                                               :ts-ms (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))})
                           (errors/record-error-diagnostic err))]
            {:ok? false
             :state st-err
             :response (errors/canonical-error->wire err {"mesh_submitted" false "p2p" false "peers_targeted" 0})
             :effects [(errors/diagnose-effect err)]
             :net-envelopes []
             :stdout-events []})

          (true? (:quarantined? session))
          (let [err (errors/canonical-error :session-quarantined
                                            {:session_id session-id
                                             :rekey_required true
                                             :reoffer_recommended true
                                             :quarantine_reason (name (or (:quarantine-reason session)
                                                                          :stale-backup-tx-seq-rollback))})
                st-err (errors/record-error-diagnostic state err)]
            {:ok? false
             :state st-err
             :response (errors/canonical-error->wire err {"session_id" session-id
                                                          "rekey_required" true
                                                          "reoffer_recommended" true
                                                          "mesh_submitted" false
                                                          "p2p" false
                                                          "peers_targeted" 0})
             :effects [(errors/diagnose-effect err)]
             :net-envelopes []
             :stdout-events []})

          (or (true? (:tx-tainted? session)) (true? (:rekey-required? session)))
          {:ok? false
           :state state
           :response {"ok" false "error" "session-key-tainted-rollback"
                      "session_id" session-id
                      "rekey_required" true
                      "reoffer_recommended" true
                      "mesh_submitted" false "p2p" false "peers_targeted" 0}
           :net-envelopes []
           :stdout-events []}

          (and (true? (:require-pqc? state))
               (not (sealed/hybrid-suite? (or (:suite session) sealed/suite-v1-chacha20poly1305))))
          {:ok? false
           :state (common/bump-diag state :pqc-suite-required-rejected)
           :response {"ok" false "error" "pqc-suite-required"
                      "session_id" session-id
                      "suite" (or (:suite session) sealed/suite-v1-chacha20poly1305)
                      "mesh_submitted" false "p2p" false "peers_targeted" 0}
           :effects [{:fx/type :fx/diagnose :reason :pqc-suite-required
                      :session-id session-id :suite (or (:suite session) sealed/suite-v1-chacha20poly1305)}]
           :net-envelopes []
           :stdout-events []}

          :else
          (let [pname (common/pubkey->petname state (:peer session))
                text (or (get cmd-map "text") (get cmd-map "message")
                         (:text cmd-map) (:message cmd-map))
                payload-hex (or (get cmd-map "payload_hex") (get cmd-map "payload-hex")
                                (:payload_hex cmd-map) (:payload-hex cmd-map))
                payload-bytes (cond (some? text) (fressian/utf8->bytes (str text))
                                    (some? payload-hex) (basalt/hex->bytes payload-hex)
                                    :else empty-bytes)]
            (if (zero? (fressian/count-bytes payload-bytes))
              {:ok? false
               :state state
               :response {"ok" false "error" "empty-payload"
                          "mesh_submitted" false "p2p" false "peers_targeted" 0}
               :net-envelopes []
               :stdout-events []}
              (let [raw-live-peers (or (get cmd-map "live_p2p_peers") (:live-p2p-peers cmd-map) (:live_p2p_peers cmd-map))
                    norm-peer (common/normalize-pubkey-hex (:peer session))
                    live-peer-entry (when (map? raw-live-peers)
                                      (or (get raw-live-peers norm-peer)
                                          (get raw-live-peers (:peer session))))
                    p2p-open? (or (true? (get-in session [:p2p :connected?]))
                                  (some? live-peer-entry))
                    live-tr (when (map? live-peer-entry)
                              (or (:transport live-peer-entry) (get live-peer-entry "transport")))
                    burn-amt (if p2p-open?
                               0
                               (long (or (get cmd-map "burn") (:burn cmd-map) (if (get state :economy-enabled? true) 500 0))))
                    sub-id (str (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map) (:subnet-id session) (:subnet-id state) "global"))
                    seq-num (inc (:tx-seq session 0))
                    suite (or (:suite session) sealed/suite-v1-chacha20poly1305)
                    sealed (sealed/seal-message (:tx-key session) seq-num payload-bytes (fressian/utf8->bytes session-id)
                                                suite {:require-pqc? (boolean (:require-pqc? state))})
                    ct-hex (basalt/bytes->hex (:ciphertext sealed))
                    ct-sha256 (crypto/sha256-hex ct-hex)
                    msg-payload {:protocol-version common/current-wire-version
                                 :wire-format common/current-wire-format
                                 :subnet-id sub-id
                                 :bitecho/type :sealed-message
                                 :session-id session-id
                                 :sender (:pubkey state)
                                 :recipient (:peer session)
                                 :epoch (effective-session-wire-epoch state session)
                                 :seq seq-num
                                 :suite suite
                                 :nonce (basalt/bytes->hex (:nonce sealed))
                                 :ciphertext ct-hex}
                    raw-gossip-env (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload msg-payload) burn-amt sub-id)
                    gossip-env (cond-> raw-gossip-env
                                 p2p-open? (assoc :p2p-direct? true
                                                  :p2p-peer (common/normalize-pubkey-hex (:peer session))
                                                  :p2p-session-id session-id))
                    max-outbox (long (or (:max-outbox-size state) 64))
                    curr-outbox (or (:outbox session) {})
                    curr-order (or (:outbox-order session) [])
                    ;; BIP-020 Catch 1: Explicit wall-clock now_ms ONLY — NEVER fall back to :epoch!
                    sent-at (long (or (common/parse-long-safe (or (get cmd-map "now_ms") (:now-ms cmd-map)) nil) 0))
                    msg-id (or (:message-id (:event gossip-env)) "")
                    next-order (conj curr-order seq-num)
                    next-outbox (assoc curr-outbox seq-num {:seq seq-num
                                                            :msg-payload msg-payload
                                                            :ciphertext-sha256 ct-sha256
                                                            :burn burn-amt
                                                            :gossip-env gossip-env
                                                            :sent-at-ms sent-at
                                                            :last-sent-ms sent-at
                                                            :created-ms sent-at
                                                            :retries 0
                                                            :msg-id msg-id})
                    [final-outbox final-order evicted-seqs] (if (> (count next-order) max-outbox)
                                                              (let [overflow (- (count next-order) max-outbox)
                                                                    evicted (subvec next-order 0 overflow)
                                                                    kept (subvec next-order overflow)]
                                                                [(apply dissoc next-outbox evicted) kept (vec evicted)])
                                                              [next-outbox next-order []])
                    overflow (count evicted-seqs)
                    diag-events (if (pos? overflow)
                                  [{"event" "diagnostic"
                                    "reason" "outbox-evicted"
                                    "eviction_reason" "capacity-overflow"
                                    "session_id" session-id
                                    "evicted_seqs" evicted-seqs}]
                                  [])
                    st0 (cond-> (-> state
                                    (assoc-in [:sessions session-id :tx-seq] seq-num)
                                    (assoc-in [:sessions session-id :outbox] final-outbox)
                                    (assoc-in [:sessions session-id :outbox-order] final-order)
                                    (update-in [:local-accounting :burned-ech] (fnil + 0) burn-amt)
                                    (hub-msg/append-delivery-ring-entry {:msg-id msg-id
                                                                         :kind :direct
                                                                         :state :submitted
                                                                         :session-id session-id
                                                                         :subnet-id sub-id
                                                                         :seq seq-num
                                                                         :ts-ms sent-at}))
                          (and (pos? burn-amt) (some? (get-in state [:account :spendable])))
                          (update-in [:account :spendable] - burn-amt))
                    new-state (if (pos? overflow)
                                (let [st-ev (reduce (fn [s ev-sq]
                                                      (record-eviction s :capacity-overflow
                                                                       {:session-id session-id :seq ev-sq :ts-ms sent-at}))
                                                    (-> st0
                                                        (update-in [:sessions session-id :outbox-evicted] (fnil + 0) overflow)
                                                        (update-in [:sessions session-id :outbox-evicted-seqs]
                                                                   (fnil (fn [v sqs] (vec (take-last 64 (into (vec v) sqs)))) [])
                                                                   evicted-seqs))
                                                    evicted-seqs)]
                                  st-ev)
                                st0)
                    bytes-sent (fressian/count-bytes payload-bytes)
                    tr-label (if p2p-open?
                               (or live-tr
                                   (get-in session [:p2p :transport])
                                   (get-in session [:p2p-meta :preferred-transport])
                                   "p2p")
                               "mesh")
                    intent (cond-> {:kind :direct
                                    :msg-id msg-id
                                    :session-id session-id
                                    :subnet-id sub-id
                                    :seq seq-num
                                    :bytes-sent bytes-sent
                                    :burn burn-amt
                                    :transport tr-label
                                    :p2p-open? p2p-open?
                                    :ts-ms sent-at}
                             pname (assoc :peer-petname pname))]
                {:ok? true
                 :state new-state
                 :effects [(common/fanout-intent-fx intent)]
                 :response (cond-> {"ok" false
                                    "pending" true
                                    "status" "prepared"
                                    "session_id" session-id
                                    "seq" seq-num
                                    "msg_id" msg-id
                                    "bytes_sent" bytes-sent
                                    "burn" burn-amt
                                    "transport" tr-label
                                    "p2p" false
                                    "p2p_direct" false
                                    "mesh_submitted" false
                                    "peers_targeted" 0}
                             pname (assoc "peer_petname" pname))
                 :net-envelopes [gossip-env]
                 :stdout-events diag-events}))))))))

(defn commit-delivery-outcome
  "Pure shell-confirmation reducer (BIP-020 Catch 1, Pillar 1 & 2).
   Reduces actual transport outcome (`{:mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error :now-ms}`)
   into confirmed response fields, delivery-telemetry counters, ring-buffer lifecycle entry,
   and counted `:diagnose {:reason :mesh-submit-failed}` on failure."
  ([state intent outcome]
   (commit-delivery-outcome state intent outcome nil))
  ([state intent outcome opts]
   (let [mesh-ok? (boolean (:mesh-submitted? outcome))
         p2p-ok? (boolean (:p2p-direct? outcome))
         delivered? (or mesh-ok? p2p-ok?)
         mesh-peers (long (or (:mesh-peers-targeted outcome) (if mesh-ok? 1 0)))
         p2p-peers (long (or (:p2p-peers-targeted outcome) (if p2p-ok? 1 0)))
         peers-targeted (+ mesh-peers p2p-peers)
         route (cond
                 (and mesh-ok? p2p-ok?) :mesh+p2p
                 mesh-ok? :mesh
                 p2p-ok? :p2p
                 :else :none)
         now-ms (long (or (:now-ms outcome) (:ts-ms intent) 0))
         err-str (or (:error outcome) (when-not delivered? "mesh-submit-failed"))
         kind (or (:kind intent) :broadcast)
         msg-id (or (:msg-id intent) "")
         diag-evt (when-not delivered?
                    (cond-> {"event" "diagnostic"
                             "reason" "mesh-submit-failed"
                             "kind" (name kind)
                             "msg_id" msg-id
                             "error" (str err-str)}
                      (:subnet-id intent) (assoc "subnet_id" (:subnet-id intent))
                      (:session-id intent) (assoc "session_id" (:session-id intent))
                      (:seq intent) (assoc "seq" (:seq intent))))
         st1 (if delivered?
               (cond-> (-> state
                           (update-in [:delivery-telemetry :sent] (fnil inc 0))
                           (update-in [:delivery-telemetry :fanout :peers-targeted] (fnil + 0) peers-targeted)
                           (hub-msg/append-delivery-ring-entry
                            (cond-> {:msg-id msg-id
                                     :kind kind
                                     :state :fanned-out
                                     :route route
                                     :peers-targeted peers-targeted
                                     :ts-ms now-ms}
                              (:subnet-id intent) (assoc :subnet-id (:subnet-id intent))
                              (:session-id intent) (assoc :session-id (:session-id intent))
                              (:seq intent) (assoc :seq (:seq intent)))))
                 mesh-ok? (update-in [:delivery-telemetry :fanout :mesh-submitted] (fnil inc 0))
                 p2p-ok? (update-in [:delivery-telemetry :fanout :p2p-direct] (fnil inc 0)))
               (-> state
                   (hub-msg/rollback-failed-broadcast intent)
                   (update-in [:delivery-telemetry :fanout :mesh-submit-failed] (fnil inc 0))
                   (common/bump-diag :mesh-submit-failed)
                   (common/bump-diag :dropped)
                   (hub-msg/append-delivery-ring-entry
                    (cond-> {:msg-id msg-id
                             :kind kind
                             :state :evicted
                             :route :none
                             :reason :mesh-disconnected
                             :error (str err-str)
                             :ts-ms now-ms}
                      (:subnet-id intent) (assoc :subnet-id (:subnet-id intent))
                      (:session-id intent) (assoc :session-id (:session-id intent))
                      (:seq intent) (assoc :seq (:seq intent))))
                   ((or (:enqueue-actionable-events-fn opts)
                        #(common/enqueue-actionable-events %1 %2 (:now-ms outcome)))
                    [diag-evt])))
         base-resp (cond-> {"ok" delivered?
                            "mesh_submitted" mesh-ok?
                            "p2p" p2p-ok?
                            "p2p_direct" p2p-ok?
                            "peers_targeted" peers-targeted
                            "fanout" {"route" (name route)
                                      "mesh_submitted" mesh-ok?
                                      "p2p_direct" p2p-ok?
                                      "mesh_peers_targeted" mesh-peers
                                      "p2p_peers_targeted" p2p-peers
                                      "peers_targeted" peers-targeted}}
                     (:subnet-id intent) (assoc "subnet_id" (:subnet-id intent))
                     (:session-id intent) (assoc "session_id" (:session-id intent))
                     (:seq intent) (assoc "seq" (:seq intent))
                     (seq msg-id) (assoc "msg_id" msg-id)
                     (some? (:burn intent)) (assoc "burn" (:burn intent))
                     (some? (:zero-burn? intent)) (assoc "zero_burn" (:zero-burn? intent))
                     (some? (:bytes-sent intent)) (assoc "bytes_sent" (:bytes-sent intent))
                     (:transport intent) (assoc "transport" (:transport intent))
                     (:peer-petname intent) (assoc "peer_petname" (:peer-petname intent))
                     (true? (:encrypted? intent)) (assoc "encrypted" true)
                     (some? (:key-epoch intent)) (assoc "key_epoch" (:key-epoch intent))
                     (:suite-id intent) (assoc "suite_id" (:suite-id intent))
                     (not delivered?) (assoc "error" (str err-str)))]
     {:ok? delivered?
      :state st1
      :response base-resp
      :stdout-events (if diag-evt [diag-evt] [])})))

(defn exec-send
  "Prepares an encrypted sealed session message for synchronous command callers."
  [state cmd-map privkey-bytes]
  (let [prep (prepare-send state cmd-map privkey-bytes)]
    (if-not (:ok? prep)
      (dissoc prep :ok?)
      (assoc (dissoc prep :ok?)
             :response (assoc (:response prep)
                              "ok" true
                              "pending_delivery" true
                              "p2p" (boolean (:p2p-open? (common/fx-fanout-intent (:effects prep)))))))))

(defn- parse-optional-nonneg-seq
  "Pure parser for optional `since_seq` inbox filter. Returns `{:ok? true :value nil}` when absent,
   `{:ok? true :value <nonneg-long>}` when valid, or `{:ok? false}` on malformed/negative values."
  [cmd-map]
  (let [has-key? (some #(contains? cmd-map %) ["since_seq" "since-seq" :since_seq :since-seq])
        raw (when has-key?
              (or (get cmd-map "since_seq") (get cmd-map "since-seq")
                  (:since_seq cmd-map) (:since-seq cmd-map)))]
    (cond
      (or (not has-key?) (nil? raw))
      {:ok? true :value nil}

      (integer? raw)
      (if (>= raw 0)
        {:ok? true :value (long raw)}
        {:ok? false})

      (and (string? raw) (re-matches #"^[0-9]+$" (str/trim raw)))
      (let [s (str/trim raw)]
        (try
          {:ok? true :value #?(:clj (Long/parseLong s) :cljs (js/parseInt s 10))}
          (catch #?(:clj Exception :cljs :default) _ {:ok? false})))

      :else
      {:ok? false})))

(defn- inbox-entry-seq
  [entry]
  (let [v (or (:seq entry) (get entry "seq")
              (:broadcast_seq entry) (:broadcast-seq entry)
              (get entry "broadcast_seq") (get entry "broadcast-seq")
              (:relay_seq entry) (:relay-seq entry)
              (get entry "relay_seq") (get entry "relay-seq"))]
    (when (number? v) (long v))))

(defn exec-inbox
  "Lists direct and broadcast inbox items filtered by optional `since_seq` / `session_id`."
  ([state] (exec-inbox state {}))
  ([state cmd-map]
   (let [raw-sub (or (get cmd-map "subnet_id") (get cmd-map "subnet-id") (:subnet-id cmd-map)
                     (get cmd-map "subnet") (:subnet cmd-map))
         subnet-filter (when (and raw-sub (not (str/blank? (str raw-sub))))
                         (str raw-sub))
         since-res (parse-optional-nonneg-seq cmd-map)]
     (if-not (:ok? since-res)
       (let [st' (common/bump-diag state :inbox-invalid-since-seq)]
         {:state st'
          :response {"ok" false
                     "error" "invalid-since-seq"}
          :effects [{:fx/type :fx/diagnose
                     :reason :inbox-invalid-since-seq}]
          :net-envelopes []
          :stdout-events []})
       (let [since-seq (:value since-res)
             peek? (boolean (or (get cmd-map "peek") (:peek cmd-map) (true? (get cmd-map :peek))))
             matches-subnet? (fn [entry]
                               (if (nil? subnet-filter)
                                 true
                                 (let [entry-sub (str (or (:subnet-id entry) (:subnet_id entry)
                                                          (get entry "subnet_id") (get entry "subnet-id")
                                                          ""))]
                                   (or (= subnet-filter entry-sub)
                                       (config/equivalent-subnet-id? subnet-filter entry-sub (:active-network-uri state))))))
             matches-seq? (fn [entry]
                            (if (nil? since-seq)
                              true
                              (let [s (inbox-entry-seq entry)]
                                (boolean (and (some? s) (> s since-seq))))))
             matches-entry? (fn [entry]
                              (and (matches-subnet? entry) (matches-seq? entry)))
             inbox-entries (vec (:inbox state))
             bcast-entries (vec (:broadcast-inbox state))
             matched-inbox (filterv matches-entry? inbox-entries)
             rem-inbox (if (or subnet-filter (some? since-seq))
                         (filterv (complement matches-entry?) inbox-entries)
                         [])
             matched-bcasts (filterv matches-entry? bcast-entries)
             rem-bcasts (if (or subnet-filter (some? since-seq))
                          (filterv (complement matches-entry?) bcast-entries)
                          [])
             enrich-entry (fn [m]
                            (let [clean-m (dissoc m :from_petname :from-petname "from_petname" "from-petname")
                                  sender (or (:from clean-m) (get clean-m "from"))
                                  pname (when sender (common/pubkey->petname state sender))
                                  sub-id (or (:subnet-id clean-m) (:subnet_id clean-m) (get clean-m "subnet_id") (get clean-m "subnet-id"))
                                  msg-id (or (:msg-id clean-m) (:msg_id clean-m) (get clean-m "msg_id") (get clean-m "msg-id"))]
                              (cond-> clean-m
                                pname (assoc :from_petname pname "from_petname" pname)
                                sub-id (assoc :subnet-id (str sub-id) :subnet_id (str sub-id) "subnet_id" (str sub-id))
                                msg-id (assoc :msg-id (str msg-id) :msg_id (str msg-id) "msg_id" (str msg-id)))))
             enriched-msgs (mapv enrich-entry matched-inbox)
             enriched-bcasts (mapv enrich-entry matched-bcasts)
             all-offers (vec (vals (:pending-offers state)))
             matched-offers (if subnet-filter (filterv matches-subnet? all-offers) all-offers)
             enriched-offers (mapv (fn [o]
                                     (let [clean-o (dissoc o :petname :nickname :caller_petname :caller-petname
                                                           "petname" "nickname" "caller_petname" "caller-petname")
                                           caller (or (:caller clean-o) (get clean-o "caller"))
                                           pname (when caller (common/pubkey->petname state caller))]
                                       (cond-> clean-o
                                         pname (assoc :caller_petname pname "caller_petname" pname))))
                                   matched-offers)
             all-rendezvous (vec (vals (:pending-rendezvous state)))
             matched-rendezvous (if subnet-filter (filterv matches-subnet? all-rendezvous) all-rendezvous)
             enriched-rendezvous (mapv (fn [r]
                                         (let [clean-r (dissoc r :caller_petname :caller-petname "caller_petname" "caller-petname")
                                               caller (or (:caller clean-r) (get clean-r "caller"))
                                               pname (when caller (common/pubkey->petname state caller))]
                                           (cond-> clean-r
                                             pname (assoc :caller_petname pname "caller_petname" pname))))
                                       matched-rendezvous)
             new-state (if peek?
                         state
                         (assoc state :inbox rem-inbox :broadcast-inbox rem-bcasts))]
         {:state new-state
          :response (cond-> {"ok" true
                             "messages" enriched-msgs
                             "broadcasts" enriched-bcasts
                             "pending_offers" enriched-offers
                             "pending_rendezvous" enriched-rendezvous}
                      peek? (assoc "peek" true)
                      (some? since-seq) (assoc "since_seq" since-seq))
          :net-envelopes []
          :stdout-events []})))))

(defn exec-close
  "Closes a sealed session, scrubs ephemeral keys, and emits a signed `:channel-close` envelope."
  ([state cmd-map privkey-bytes]
   (exec-close state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [resolved-sid (hub-msg/resolve-session-id state cmd-map :active)]
     (cond
       (and (map? resolved-sid) (false? (:ok? resolved-sid)))
       {:state state :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)} :net-envelopes [] :stdout-events []}

       (nil? resolved-sid)
       {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}

       :else
       (let [session-id resolved-sid
             session (get-in state [:sessions session-id])]
         (if-not session
           {:state state :response {"ok" false "error" "session-not-found"} :net-envelopes [] :stdout-events []}
           (let [pname (common/pubkey->petname state (:peer session))
                 sub-id (str (or (:subnet-id state) "global"))
                 burn-amt (if (get state :economy-enabled? true) 500 0)
                 sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes (str "close-" session-id))))
                 close-payload {:protocol-version common/current-wire-version
                                :wire-format common/current-wire-format
                                :subnet-id sub-id
                                :bitecho/type :channel-close
                                :session-id session-id
                                :sender (:pubkey state)
                                :recipient (:peer session)
                                :epoch (long (or (:epoch session) (:epoch state) 0))
                                :signature sig-hex}
                 gossip-env (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload close-payload) burn-amt sub-id)
                 closed-sess (-> session
                                 (assoc :state "closed")
                                 (dissoc :tx-key :rx-key :ephemeral-priv :p2p))
                 new-state (-> state
                               (assoc-in [:sessions session-id] closed-sess)
                               ((or (:bump-peer-rpc-generation-fn opts) common/bump-peer-rpc-generation) session-id))]
             {:state new-state
              :response (cond-> {"ok" true "session_id" session-id "state" "closed"}
                          pname (assoc "peer_petname" pname))
              :net-envelopes [gossip-env]
              :stdout-events []})))))))

(defn handle-wire-offer
  "Handles incoming wire channel-offer message, validating signatures, hashes, and network-uri."
  ([state msg] (handle-wire-offer state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
           st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
           network-mismatch? (or (and (string? msg-net) (string? st-net)
                                      (not= (str/trim msg-net) (str/trim st-net))
                                      (not (and (= (str/trim msg-net) "global") (true? (:allow-legacy-global-offers? state)))))
                                 (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
       (if network-mismatch?
         {:state (common/bump-diag state :network-replay-rejected)
          :net-envelopes []
          :stdout-events []}
         (if-not (and (map? msg)
                      (string? (:caller msg))
                      (string? (:callee msg))
                      (= (common/normalize-pubkey-hex (:callee msg)) (common/normalize-pubkey-hex (:pubkey state)))
                      (string? (:caller-ephemeral-pub msg))
                      (string? (:signature msg))
                      (integer? (:epoch msg))
                      (common/valid-pubkey-hex? (:caller msg))
                      (common/valid-pubkey-hex? (:callee msg)))
           {:state state :net-envelopes [] :stdout-events []}
           (let [caller-pub (try (basalt/hex->bytes (:caller msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 expected-sid (hub-msg/compute-session-id (:caller msg) (:callee msg) (:caller-ephemeral-pub msg))
                 expected-hash-legacy (compute-offer-hash msg)
                 expected-hash-sealed (sealed/offer-hash msg)
                 wire-dac (or (:dac msg) (get msg "dac"))
                 dac-id (or (:dac-id msg) (get msg "dac_id")
                            (when wire-dac (or (:dac-id wire-dac) (get wire-dac "dac_id") (get wire-dac "dac-id"))))
                 burn-num (common/parse-long-safe (or (:price msg) (:burn msg)) 0)
                 epoch-num (common/parse-long-safe (:epoch msg) 0)
                 net-str (when (and (string? msg-net) (not (str/blank? msg-net))) (str/trim msg-net))
                 expected-hash-5field (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str (:caller msg) "-" (:callee msg) "-" (:caller-ephemeral-pub msg) "-" epoch-num "-" burn-num
                                                                                                   (when (and (string? dac-id) (not (str/blank? dac-id))) (str "|" dac-id))
                                                                                                   (when net-str (str "|net:" net-str))))))
                 valid-hashes? (and (= (:session-id msg) expected-sid)
                                    (or (= (:offer-hash msg) expected-hash-legacy)
                                        (= (:offer-hash msg) expected-hash-sealed)
                                        (= (:offer-hash msg) expected-hash-5field)
                                        (matching-offer-hash? msg state (:offer-hash msg))))
                 caller-suites (or (:crypto-suites msg) (get msg "crypto_suites") (get msg "crypto-suites"))
                 callee-suites (or (:crypto-suites state) sealed/default-crypto-suites)
                 suite-negotiation (sealed/negotiate-crypto-suite (or caller-suites [sealed/suite-v1-chacha20poly1305])
                                                                  callee-suites
                                                                  {:require-pqc? (boolean (:require-pqc? state))})
                 valid-suite? (:ok? suite-negotiation)
                 selected-suite (:selected-suite suite-negotiation)
                 hybrid-selected? (and valid-suite? (sealed/hybrid-suite? selected-suite))
                 caller-mlkem-ek (or (:caller-mlkem-ek msg) (get msg "caller_mlkem_ek"))
                 caller-mlkem-sig (or (:caller-mlkem-sig msg) (get msg "caller_mlkem_sig"))
                 valid-hybrid-kem? (if-not hybrid-selected?
                                     true
                                     (let [ek-bytes (when (and (string? caller-mlkem-ek)
                                                               (= (* 2 pqc/mlkem768-ek-bytes) (count caller-mlkem-ek)))
                                                      (try (basalt/hex->bytes caller-mlkem-ek)
                                                           (catch #?(:clj Exception :cljs :default) _ nil)))
                                           kem-sig-bytes (when (string? caller-mlkem-sig)
                                                           (try (basalt/hex->bytes caller-mlkem-sig)
                                                                (catch #?(:clj Exception :cljs :default) _ nil)))]
                                       (boolean (and ek-bytes kem-sig-bytes caller-pub
                                                     (crypto/verify caller-pub
                                                                    (fressian/utf8->bytes (str (:offer-hash msg) "|" caller-mlkem-ek))
                                                                    kem-sig-bytes)))))
                 valid-sig? (and valid-hashes?
                                 valid-suite?
                                 caller-pub sig-bytes
                                 (crypto/verify caller-pub (fressian/utf8->bytes (:offer-hash msg)) sig-bytes))
                 ref-epoch (:epoch state)
                 wire-dac (or (:dac msg) (get msg "dac"))
                 dac-check (when wire-dac
                             (hub-econ/verify-dac wire-dac {:expected-agent-pubkey (:caller msg)
                                                            :current-epoch ref-epoch
                                                            :revoked-dac-ids (:revoked-dacs state)
                                                            :required-scope "offer"}))
                 economy-enabled? (get state :economy-enabled? true)
                 burn-floor (common/effective-signaling-burn-floor state)
                 actual-burn (long (or (:burn msg) 0))]
             (cond
               (and (true? (:require-pqc? state)) (not valid-suite?))
               {:state (common/bump-diag state :pqc-suite-required-rejected)
                :effects [{:fx/type :fx/diagnose :reason :pqc-suite-required :session-id (:session-id msg)}]
                :net-envelopes []
                :stdout-events []}

               (and hybrid-selected? (not valid-hybrid-kem?))
               {:state (common/bump-diag state :pqc-offer-kem-invalid)
                :net-envelopes []
                :stdout-events []}

               (or (not valid-sig?)
                   (not valid-suite?)
                   (and economy-enabled? (< actual-burn burn-floor))
                   (and wire-dac (not (:ok? dac-check))))
               {:state state :net-envelopes [] :stdout-events []}

               :else
               (let [sid (:session-id msg)
                     clean-offer (cond-> (select-keys msg [:bitecho/type :session-id :subnet-id :caller :callee :caller-ephemeral-pub :epoch :price :home-node :offer-hash :burn :signature :crypto-suites :network-uri :caller-mlkem-ek :caller-mlkem-sig])
                                   selected-suite (assoc :selected-suite selected-suite)
                                   (and wire-dac (:ok? dac-check)) (assoc :dac (:dac dac-check)))]
                 (cond
                   (contains? (:sessions state) sid)
                   (let [new-state (update-in state [:sessions sid :replays-deduped] (fnil inc 0))]
                     {:state new-state :net-envelopes [] :stdout-events []})

                   (contains? (:pending-offers state) sid)
                   {:state state :net-envelopes [] :stdout-events []}

                   (:autonomous? state)
                   (let [accept-res (exec-accept (assoc-in state [:pending-offers sid] clean-offer)
                                                 {"session_id" sid}
                                                 privkey-bytes)]
                     {:state (:state accept-res)
                      :net-envelopes (:net-envelopes accept-res)
                      :stdout-events (:stdout-events accept-res)})

                   :else
                   (let [caller-pname (common/pubkey->petname state (:caller clean-offer))
                         offer-dac (:dac clean-offer)
                         dac-anchor (when offer-dac (or (:anchor-pubkey offer-dac) (get offer-dac "anchor_pubkey")))
                         dac-id (when offer-dac (or (:dac-id offer-dac) (get offer-dac "dac_id")))
                         event (cond-> {"event" "offer-received"
                                        "session_id" sid
                                        "caller" (:caller clean-offer)
                                        "price" (:price clean-offer)}
                                 caller-pname (assoc "caller_petname" caller-pname)
                                 dac-anchor (assoc "anchor_pubkey" dac-anchor)
                                 dac-id (assoc "dac_id" dac-id))]
                     {:state (assoc-in state [:pending-offers sid] clean-offer)
                      :net-envelopes []
                      :stdout-events [event]}))))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn handle-wire-accept
  "Handles incoming wire channel-accept message, validating delivery ack and network-uri."
  ([state msg] (handle-wire-accept state msg nil))
  ([state msg privkey-bytes]
   (try
     (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
           st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
           network-mismatch? (and (string? msg-net) (string? st-net)
                                  (not= (str/trim msg-net) (str/trim st-net)))]
       (if network-mismatch?
         {:state (common/bump-diag state :cross-network-accept-rejected)
          :net-envelopes []
          :stdout-events []}
         (if-not (and (map? msg)
                      (string? (:session-id msg))
                      (or (nil? (:caller msg)) (= (common/normalize-pubkey-hex (:caller msg)) (common/normalize-pubkey-hex (:pubkey state)))))
           {:state state :net-envelopes [] :stdout-events []}
           (let [session-id (:session-id msg)
                 session (get-in state [:sessions session-id])]
             (cond
               (and session (or (= "open" (:state session)) (= :open (:phase session))))
               {:state (update-in state [:sessions session-id :replays-deduped] (fnil inc 0))
                :net-envelopes []
                :stdout-events []}

               (not (and session (or (= "offered" (:state session)) (= :offered (:phase session)))))
               {:state state :net-envelopes [] :stdout-events []}

               :else
               (let [callee-pub (try (basalt/hex->bytes (:callee msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                     sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                     raw-sel-suite (or (:selected-suite msg) (:suite msg))
                     sel-str (when raw-sel-suite (if (keyword? raw-sel-suite) (name raw-sel-suite) (str raw-sel-suite)))
                     offered-suites (set (map #(if (keyword? %) (name %) (str %))
                                              (or (:crypto-suites session) sealed/default-crypto-suites)))
                     suite-valid? (if sel-str
                                    (and (contains? offered-suites sel-str)
                                         (contains? sealed/supported-crypto-suites sel-str))
                                    (contains? offered-suites sealed/suite-v1-chacha20poly1305))
                     effective-suite (or sel-str sealed/suite-v1-chacha20poly1305)
                     hybrid-effective? (sealed/hybrid-suite? effective-suite)
                     callee-mlkem-ct (when hybrid-effective?
                                       (or (:callee-mlkem-ct msg) (get msg "callee_mlkem_ct")))
                     valid-ct-shape? (or (not hybrid-effective?)
                                         (and (string? callee-mlkem-ct)
                                              (= (* 2 pqc/mlkem768-ct-bytes) (count callee-mlkem-ct))))
                     sig-input (cond
                                 (and sel-str hybrid-effective? callee-mlkem-ct)
                                 (str session-id "-" (:callee-ephemeral-pub msg) "|" sel-str "|" callee-mlkem-ct)

                                 sel-str
                                 (str session-id "-" (:callee-ephemeral-pub msg) "|" sel-str)

                                 :else
                                 (str session-id "-" (:callee-ephemeral-pub msg)))
                     valid-ack? (rendezvous/verify-delivery-ack (:delivery-ack msg) (:callee msg))
                     valid-sig? (and suite-valid?
                                     valid-ct-shape?
                                     callee-pub sig-bytes
                                     (crypto/verify callee-pub
                                                    (fressian/utf8->bytes sig-input)
                                                    sig-bytes))]
                 (cond
                   (and hybrid-effective? (not (and valid-ct-shape? valid-sig?)))
                   {:state (common/bump-diag state :pqc-accept-kem-failed)
                    :net-envelopes []
                    :stdout-events []}

                   (not (and valid-ack? valid-sig?))
                   {:state state :net-envelopes [] :stdout-events []}

                   :else
                   (let [callee-eph (try (basalt/hex->bytes (:callee-ephemeral-pub msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                         eph-priv (or (:ephemeral-priv session)
                                      (when (and (:offer-nonce session) privkey-bytes)
                                        (:private (sealed/derive-offer-x25519-keypair privkey-bytes (:offer-nonce session) (:caller msg) (:callee msg)))))
                         keys-res (if hybrid-effective?
                                    (let [ct-bytes (try (basalt/hex->bytes callee-mlkem-ct) (catch #?(:clj Exception :cljs :default) _ nil))
                                          kem-dk (or (:ephemeral-kem-dk session)
                                                     (when (and (:offer-nonce session) privkey-bytes)
                                                       (:private-key (sealed/derive-offer-mlkem768-keypair privkey-bytes
                                                                                                           (:offer-nonce session)
                                                                                                           (:caller msg)
                                                                                                           (:callee msg)))))
                                          dec-res (when (and ct-bytes kem-dk)
                                                    (pqc/mlkem768-decapsulate (pqc/default-mlkem768-provider) kem-dk ct-bytes))]
                                      (if (and callee-eph eph-priv (:ok? dec-res))
                                        (sealed/derive-hybrid-session-keys eph-priv callee-eph (:shared-secret dec-res) session-id :initiator)
                                        {:ok? false :error :pqc-accept-kem-failed}))
                                    (let [shared-sec (when (and callee-eph eph-priv) (sealed/x25519-shared-secret eph-priv callee-eph))]
                                      (if shared-sec
                                        (assoc (sealed/derive-channel-keys shared-sec session-id :initiator) :ok? true)
                                        {:ok? false :error :x25519-failed})))]
                     (if-not (:ok? keys-res)
                       {:state (if hybrid-effective?
                                 (common/bump-diag state :pqc-accept-kem-failed)
                                 state)
                        :net-envelopes []
                        :stdout-events []}
                       (let [keys keys-res
                             updated-sess (-> session
                                              (assoc :state "open"
                                                     :suite effective-suite
                                                     :tx-seq 0
                                                     :acked-seq 0
                                                     :rx-high-seq 0
                                                     :contiguous-rx-seq 0
                                                     :replays-deduped 0
                                                     :outbox-evicted 0
                                                     :outbox {}
                                                     :outbox-order []
                                                     :tx-key (:tx-key keys)
                                                     :rx-key (:rx-key keys)
                                                     :replay-window (sealed/init-replay-window))
                                              (dissoc :ephemeral-priv :offer-nonce :ephemeral-kem-dk))
                             new-state (-> state
                                           (assoc-in [:sessions session-id] updated-sess)
                                           (update :vouchers (fnil conj []) (:delivery-ack msg)))
                             callee-pname (common/pubkey->petname state (:callee msg))
                             event (cond-> {"event" "channel-opened" "session_id" session-id "peer" (:callee msg)}
                                     callee-pname (assoc "peer_petname" callee-pname))]
                         {:state new-state
                          :net-envelopes []
                          :stdout-events [event]}))))))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn- advance-contiguous-rx-seq
  "Advances the contiguous received sequence number starting from contiguous-seq
   as long as contiguous-seq + 1 is present in seen-set or past the window horizon."
  [contiguous-seq seen-set ^long highest-seq]
  (let [window-size 64
        horizon (- highest-seq window-size)]
    (loop [curr (long (or contiguous-seq 0))]
      (let [next-seq (inc curr)]
        (cond
          (contains? seen-set next-seq) (recur next-seq)
          (and (pos? horizon) (<= next-seq horizon)) (recur next-seq)
          :else curr)))))

(defn- prune-rx-ciphertext-hashes
  "Retains at most 64 most recent seq -> ciphertext-sha256 entries in the replay window."
  [hashes highest-seq]
  (let [horizon (- (long highest-seq) 64)]
    (reduce-kv (fn [acc k v]
                 (if (> (long k) horizon)
                   (assoc acc k v)
                   acc))
               {}
               (or hashes {}))))

(defn handle-wire-sealed-msg
  "Handles an incoming `:sealed-message` frame with anti-replay, ACK generation, and optional peer-RPC delegation."
  ([state msg privkey-bytes]
   (handle-wire-sealed-msg state msg privkey-bytes nil))
  ([state msg privkey-bytes transport-opts]
   (try
     (if-not (and (map? msg)
                  (string? (:recipient msg)) (= (common/normalize-pubkey-hex (:recipient msg)) (common/normalize-pubkey-hex (:pubkey state)))
                  (string? (:session-id msg))
                  (integer? (:seq msg))
                  (string? (:nonce msg))
                  (string? (:ciphertext msg)))
       {:state state :net-envelopes [] :stdout-events []}
       (let [session-id (:session-id msg)
             session (get-in state [:sessions session-id])]
         (if-not (and session (= "open" (:state session)))
           (let [early-sessions (get state :early-sealed-messages {})
                 cur-buf (get early-sessions session-id [])
                 max-per-session 8
                 max-sessions 32
                 within-caps? (and (< (count cur-buf) max-per-session)
                                   (or (contains? early-sessions session-id)
                                       (< (count early-sessions) max-sessions)))
                 new-state (if within-caps?
                             (-> state
                                 (assoc-in [:early-sealed-messages session-id] (conj cur-buf msg))
                                 (common/bump-diag :early-sealed-message-buffered))
                             (common/bump-diag state :early-sealed-message-dropped))]
             {:state new-state :net-envelopes [] :stdout-events []})
           (let [msg-seq (long (:seq msg))
                 incoming-ct-sha256 (crypto/sha256-hex (:ciphertext msg))
                 prev-rx-high (long (:rx-high-seq session 0))
                 chk (sealed/check-and-advance-replay-window (:replay-window session) msg-seq)]
             (cond
               (:accepted? chk)
               (let [ct (try (basalt/hex->bytes (:ciphertext msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                     pqc-req? (boolean (:require-pqc? state))
                     decrypted (when ct (sealed/open-message (:rx-key session) msg-seq ct (fressian/utf8->bytes session-id)
                                                             (:suite session) (:suite msg) {:require-pqc? pqc-req?}))]
                 (if-not decrypted
                   {:state (if (and pqc-req?
                                    (not (sealed/hybrid-suite? (or (:suite msg) (:suite session)))))
                             (common/bump-diag state :pqc-suite-required-rejected)
                             state)
                    :net-envelopes [] :stdout-events []}
                   (let [rx-gap? (> msg-seq (inc prev-rx-high))
                         new-rx-high-seq (max prev-rx-high msg-seq)
                         new-contiguous (advance-contiguous-rx-seq (:contiguous-rx-seq session 0)
                                                                   (:seen (:window chk))
                                                                   (:highest-seq (:window chk) 0))
                         seen-seqs (vec (sort (:seen (:window chk))))
                         ack-env (hub-msg/build-session-ack-envelope state session-id (:sender msg) new-contiguous msg-seq seen-seqs privkey-bytes)
                         rpc-frame (peer-rpc/decode-peer-rpc-v2-bytes decrypted)
                         rpc-like? (and (nil? rpc-frame) (fressian/bytes? decrypted)
                                        (let [n (fressian/count-bytes decrypted)]
                                          (and (pos? n)
                                               (or (= 0xc0 (bit-and 0xff (int #?(:clj (aget ^bytes decrypted 0) :cljs (aget decrypted 0)))))
                                                   (and (>= n 5) (= "BPR1:" (try (subs (fressian/bytes->utf8 decrypted) 0 5) (catch #?(:clj Exception :cljs :default) _ nil))))))))
                         text (when-not (or rpc-frame rpc-like?)
                                (try (fressian/bytes->utf8 decrypted) (catch #?(:clj Exception :cljs :default) _ nil)))
                         sender-pname (common/pubkey->petname state (:sender msg))
                         next-hashes (-> (or (:rx-ciphertext-hashes session) {})
                                         (assoc msg-seq incoming-ct-sha256)
                                         (prune-rx-ciphertext-hashes new-rx-high-seq))
                         updated-sess (assoc session
                                             :replay-window (:window chk)
                                             :rx-high-seq new-rx-high-seq
                                             :contiguous-rx-seq new-contiguous
                                             :rx-ciphertext-hashes next-hashes)
                         base-state (cond-> (assoc-in state [:sessions session-id] updated-sess)
                                      rx-gap? (common/bump-diag :session-rx-gap-detected))]
                     (cond
                       rpc-frame
                       (if-let [rpc-fn (:handle-peer-rpc-frame-fn transport-opts)]
                         (rpc-fn base-state session-id (:sender msg) msg-seq rpc-frame ack-env privkey-bytes (dissoc transport-opts :handle-peer-rpc-frame-fn))
                         {:state base-state
                          :net-envelopes (if ack-env [ack-env] [])
                          :stdout-events []})

                       rpc-like?
                       (let [diag-fx {:fx/type :fx/diagnose
                                      :code :session-rpc-decode-failed
                                      :reason :session-rpc-decode-failed
                                      :severity :error
                                      :session-id session-id
                                      :sender (:sender msg)
                                      :seq msg-seq}]
                         {:state (common/bump-diag base-state :session-rpc-decode-failed)
                          :net-envelopes (if ack-env [ack-env] [])
                          :stdout-events []
                          :effects [diag-fx]})

                       :else
                       (let [inbox-item {:type :direct
                                         :session-id session-id
                                         :session_id session-id
                                         :from (:sender msg)
                                         :seq msg-seq
                                         :text text
                                         :payload-hex (basalt/bytes->hex decrypted)
                                         :payload_hex (basalt/bytes->hex decrypted)}
                             new-state (update base-state :inbox hub-msg/append-bounded-inbox inbox-item)
                             event (cond-> {"event" "message-received"
                                            "session_id" session-id
                                            "from" (:sender msg)
                                            "seq" msg-seq}
                                     text (assoc "text" text)
                                     sender-pname (assoc "from_petname" sender-pname))]
                         {:state new-state
                          :net-envelopes (if ack-env [ack-env] [])
                          :stdout-events [event]})))))

               (contains? #{:replayed-seq :stale-seq} (:error chk))
               (let [err-kind (:error chk)
                     stored-digest (get-in session [:rx-ciphertext-hashes msg-seq])
                     identical-retransmit? (and (= err-kind :replayed-seq)
                                                (some? stored-digest)
                                                (= stored-digest incoming-ct-sha256))
                     contig (:contiguous-rx-seq session 0)
                     seen-seqs (vec (sort (:seen (:replay-window session))))]
                 (if identical-retransmit?
                  ;; Benign duplicate retransmit of identical ciphertext (lost ACK retry)
                   (let [ack-env (hub-msg/build-session-ack-envelope state session-id (:sender msg) contig msg-seq seen-seqs privkey-bytes)
                         new-state (-> state
                                       (update-in [:sessions session-id :replays-deduped] (fnil inc 0))
                                       (hub-msg/record-suppression :duplicate-replay))]
                     {:state new-state
                      :net-envelopes (if ack-env [ack-env] [])
                      :stdout-events []})
                  ;; BIP-021 §2.4: Rollback / conflicting replay or >= 64 :stale-seq!
                  ;; Never decrement :rx-high-seq or deliver to :inbox; emit signed rollback ACK.
                   (let [rollback-opts (cond-> {:replay-rejected? true
                                                :rejected-seq msg-seq
                                                :peer-high-seq prev-rx-high}
                                         stored-digest (assoc :accepted-ciphertext-sha256 stored-digest))
                         ack-env (hub-msg/build-session-ack-envelope state session-id (:sender msg) contig msg-seq seen-seqs privkey-bytes rollback-opts)
                         replay-evt {"event" "session-replay-detected"
                                     "session_id" session-id
                                     "from" (:sender msg)
                                     "seq" msg-seq
                                     "rx_high_seq" prev-rx-high
                                     "reason" (name err-kind)}
                         new-state (cond-> (-> state
                                               (update-in [:sessions session-id :replays-deduped] (fnil inc 0))
                                               (common/bump-diag :session-replay-detected)
                                               (hub-msg/record-suppression :duplicate-replay))
                                     (= err-kind :stale-seq)
                                     (common/bump-diag :session-stale-seq-detected))]
                     {:state new-state
                      :net-envelopes (if ack-env [ack-env] [])
                      :stdout-events [replay-evt]})))

               :else
               {:state state :net-envelopes [] :stdout-events []})))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn handle-wire-session-ack
  "Handles an incoming signed `:session-ack` frame, pruning acknowledged outbox entries and detecting rollback."
  ([state msg]
   (handle-wire-session-ack state msg nil))
  ([state msg privkey-bytes]
   (try
     (if-not (and (map? msg)
                  (string? (:recipient msg)) (= (common/normalize-pubkey-hex (:recipient msg)) (common/normalize-pubkey-hex (:pubkey state)))
                  (string? (:session-id msg))
                  (string? (:signature msg))
                  (integer? (:ack-seq msg))
                  (integer? (:acked-seq msg))
                  (coll? (:seen-seqs msg)))
       {:state state :net-envelopes [] :stdout-events []}
       (let [session-id (:session-id msg)
             session (get-in state [:sessions session-id])]
         (if-not (and session
                      (= "open" (:state session))
                      (= (:sender msg) (:peer session)))
           {:state state :net-envelopes [] :stdout-events []}
           (let [peer-pub (try (basalt/hex->bytes (:peer session)) (catch #?(:clj Exception :cljs :default) _ nil))
                 sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 ack-seq (long (or (:ack-seq msg) 0))
                 acked-seq (long (or (:acked-seq msg) 0))
                 raw-peer-high (:peer-high-seq msg)
                 peer-high-seq (long (or raw-peer-high (max ack-seq acked-seq)))
                 overflow? (or (> peer-high-seq max-safe-js-seq)
                               (> ack-seq max-safe-js-seq)
                               (> acked-seq max-safe-js-seq)
                               (neg? peer-high-seq))
                 seen-vec (vec (sort (or (:seen-seqs msg) [])))
                 rollback-fields (select-keys msg [:replay-rejected? :rejected-seq :peer-high-seq :accepted-ciphertext-sha256])
                 ;; BIP-021 §2.4: zero legacy-signature fallback when any rollback field is present
                 canonical-bytes (hub-msg/compute-ack-sign-bytes session-id ack-seq acked-seq seen-vec rollback-fields)
                 valid-sig? (and (not overflow?)
                                 peer-pub sig-bytes
                                 (crypto/verify peer-pub canonical-bytes sig-bytes))]
             (if-not valid-sig?
               {:state (if overflow?
                         (common/bump-diag state :session-ack-invalid)
                         state)
                :net-envelopes []
                :stdout-events []}
               (let [local-tx-seq (long (:tx-seq session 0))
                     curr-outbox (or (:outbox session) {})
                     curr-order (or (:outbox-order session) [])
                     rejected-seq (when (integer? (:rejected-seq msg)) (long (:rejected-seq msg)))
                     accepted-ct (:accepted-ciphertext-sha256 msg)
                     digest-mismatch? (boolean
                                       (when (and accepted-ct rejected-seq)
                                         (when-let [ob-item (get curr-outbox rejected-seq)]
                                           (and (:ciphertext-sha256 ob-item)
                                                (not= accepted-ct (:ciphertext-sha256 ob-item))))))
                     rollback-detected? (or (> peer-high-seq local-tx-seq)
                                            (true? (:replay-rejected? msg))
                                            digest-mismatch?)]
                 (if rollback-detected?
                   ;; Strict ordering: evict colliding outbox entries BEFORE (acked? s) purge!
                   (let [colliding-seqs (vec (sort (filter (fn [s]
                                                             (let [sl (long s)]
                                                               (or (<= sl peer-high-seq)
                                                                   (and rejected-seq (= sl rejected-seq)))))
                                                           (keys curr-outbox))))
                         rem-outbox (apply dissoc curr-outbox colliding-seqs)
                         colliding-set (set colliding-seqs)
                         rem-order (filterv #(not (contains? colliding-set %)) curr-order)
                         st-evicted (reduce (fn [s ev-sq]
                                              (record-eviction s :rollback-collision
                                                               {:session-id session-id :seq ev-sq}))
                                            state
                                            colliding-seqs)
                         fence-seq (max local-tx-seq peer-high-seq)
                         updated-sess (assoc session
                                             :tx-seq fence-seq
                                             :acked-seq (max (long (:acked-seq session 0)) ack-seq)
                                             :tx-tainted? true
                                             :rekey-required? true
                                             :reoffer-recommended? true
                                             :outbox rem-outbox
                                             :outbox-order rem-order
                                             :outbox-evicted (+ (long (:outbox-evicted session 0)) (count colliding-seqs)))
                         mismatch-evt {"event" "session-seq-mismatch"
                                       "session_id" session-id
                                       "peer" (:peer session)
                                       "local_tx_seq" local-tx-seq
                                       "peer_high_seq" peer-high-seq
                                       "affected_seqs" colliding-seqs
                                       "rekey_required" true
                                       "reoffer_recommended" true}
                         st1 (-> st-evicted
                                 (assoc-in [:sessions session-id] updated-sess)
                                 (common/bump-diag :session-tx-seq-rollback-detected)
                                 (common/bump-diag :session-tx-seq-rollback-evicted (count colliding-seqs)))
                         ;; Autonomous mode: auto-initiate real X25519 key-rotating channel-offer (NEVER p2p-offer!)
                         rekey-res (when (and (true? (:autonomous? st1)) privkey-bytes)
                                     (exec-offer st1
                                                 {"cmd" "offer"
                                                  "callee" (:peer session)
                                                  "subnet_id" (or (:subnet-id session) (:subnet-id st1) "global")
                                                  "price" (long (or (:price session) 0))
                                                  "burn" (if (get st1 :economy-enabled? true)
                                                           (common/effective-signaling-burn-floor st1)
                                                           0)}
                                                 privkey-bytes))]
                     {:state (if rekey-res (:state rekey-res) st1)
                      :net-envelopes (if rekey-res (:net-envelopes rekey-res) [])
                      :stdout-events (into [mismatch-evt] (when rekey-res (:stdout-events rekey-res)))})
                   (let [new-acked-seq (max (long (:acked-seq session 0)) ack-seq)
                         seen-set (set (map long seen-vec))
                         acked? (fn [s] (or (<= (long s) ack-seq) (= (long s) acked-seq) (contains? seen-set (long s))))
                         purged-outbox (reduce-kv (fn [m s item]
                                                    (if (acked? s)
                                                      m
                                                      (assoc m s item)))
                                                  {}
                                                  curr-outbox)
                         purged-order (filterv #(not (acked? %)) curr-order)
                         newly-acked (max 0 (- (count curr-outbox) (count purged-outbox)))
                         updated-sess (assoc session
                                             :acked-seq new-acked-seq
                                             :outbox purged-outbox
                                             :outbox-order purged-order)
                         new-state (cond-> (assoc-in state [:sessions session-id] updated-sess)
                                     (pos? newly-acked)
                                     (update-in [:delivery-telemetry :acked] (fnil + 0) newly-acked))]
                     {:state new-state
                      :net-envelopes []
                      :stdout-events []}))))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn build-unacked-replay-envelopes
  "Extracts unacknowledged session outbox messages and returns signed gossip envelopes
   for failover/reconnect replay, reusing existing signed gossip envelopes to preserve
   message-id deduplication and prevent double-burn."
  ([state privkey-bytes]
   (build-unacked-replay-envelopes state privkey-bytes nil nil))
  ([state privkey-bytes session-id-filter]
   (build-unacked-replay-envelopes state privkey-bytes session-id-filter nil))
  ([state privkey-bytes session-id-filter opts]
   (if-not privkey-bytes
     []
     (let [sessions (into (sorted-map)
                          (filter (fn [[sid s]]
                                    (and (= "open" (:state s))
                                         (or (nil? session-id-filter)
                                             (= sid session-id-filter))))
                                  (:sessions state)))]
       (vec
        (for [[_ sess] sessions
              seq-num (or (seq (:outbox-order sess)) (sort (keys (or (:outbox sess) {}))))
              :let [item (get-in sess [:outbox seq-num])]
              :when item
              :let [env (:gossip-env item)]]
          (if env
            env
            (let [msg (:msg-payload item)
                  burn (or (:burn item) 500)]
              (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload msg) burn "global" opts)))))))))

(defn handle-wire-close
  "Handles an incoming signed `:channel-close` wire message and transitions the session to closed."
  ([state msg]
   (handle-wire-close state msg nil))
  ([state msg opts]
   (try
     (if-not (and (map? msg)
                  (string? (:session-id msg)) (not (str/blank? (:session-id msg)))
                  (string? (:sender msg)) (common/valid-pubkey-hex? (:sender msg))
                  (string? (:signature msg)) (not (str/blank? (:signature msg))))
       {:state state :net-envelopes [] :stdout-events []}
       (let [session-id (:session-id msg)
             session (get-in state [:sessions session-id])]
         (if-not (and session (not= "closed" (:state session)))
           {:state state :net-envelopes [] :stdout-events []}
           (let [sender-pub (try (basalt/hex->bytes (:sender msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                 valid-sig? (and sender-pub sig-bytes
                                 (crypto/verify sender-pub (fressian/utf8->bytes (str "close-" session-id)) sig-bytes))]
             (if-not valid-sig?
               {:state state :net-envelopes [] :stdout-events []}
               (let [closed-sess (-> session
                                     (assoc :state "closed")
                                     (dissoc :tx-key :rx-key :ephemeral-priv))
                     new-state (-> state
                                   (assoc-in [:sessions session-id] closed-sess)
                                   ((or (:bump-peer-rpc-generation-fn opts) common/bump-peer-rpc-generation) session-id))
                     peer-pname (common/pubkey->petname state (:sender msg))
                     event (cond-> {"event" "channel-closed" "session_id" session-id "peer" (:sender msg)}
                             peer-pname (assoc "peer_petname" peer-pname))]
                 {:state new-state
                  :net-envelopes []
                  :stdout-events [event]}))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

(defn handle-wire-rendezvous-header
  "Callee receives Phase 1 :rendezvous-offer-header wire payload.
   Evaluates callee policy (min-burn, allowlist) and either auto-accepts or buffers in :pending-rendezvous."
  [state msg privkey-bytes]
  (try
    (if-not (and (map? msg)
                 (string? (:caller msg)) (common/valid-pubkey-hex? (:caller msg))
                 (string? (:callee msg)) (common/valid-pubkey-hex? (:callee msg))
                 (string? (:offer-hash msg)) (not (str/blank? (:offer-hash msg)))
                 (string? (:home-node msg)) (not (str/blank? (:home-node msg)))
                 (string? (:signature msg)) (not (str/blank? (:signature msg)))
                 (integer? (:epoch msg))
                 (integer? (:burn msg))
                 (>= (long (:burn msg)) 0)
                 (or (nil? (:topic msg)) (string? (:topic msg)))
                 (= (common/normalize-pubkey-hex (:callee msg)) (common/normalize-pubkey-hex (:pubkey state))))
      {:state state :net-envelopes [] :stdout-events []}
      (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
            st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
            network-mismatch? (or (and (string? msg-net) (string? st-net)
                                       (not= (str/trim msg-net) (str/trim st-net)))
                                  (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
        (if network-mismatch?
          {:state (common/bump-diag state :network-replay-rejected)
           :net-envelopes []
           :stdout-events []}
          (let [caller (:caller msg)
                callee (:callee msg)
                offer-hash (:offer-hash msg)
                epoch (long (:epoch msg))
                burn (long (:burn msg))
                topic (str (or (:topic msg) ""))
                home-node (:home-node msg)
                wire-dac (or (:dac msg) (get msg "dac"))
                dac-check (when wire-dac
                            (hub-econ/verify-dac wire-dac {:expected-agent-pubkey caller
                                                           :current-epoch (:epoch state)
                                                           :revoked-dac-ids (:revoked-dacs state)}))]
            (if (and wire-dac (not (:ok? dac-check)))
              {:state state :net-envelopes [] :stdout-events []}
              (let [dac-id (when (and wire-dac (:ok? dac-check))
                             (or (:dac-id (:dac dac-check)) (get (:dac dac-check) "dac_id")))
                    suites (or (:crypto-suites msg) (get msg "crypto_suites") (get msg "crypto-suites"))
                    header-str (canonical-rendezvous-header-str caller callee offer-hash epoch burn topic home-node dac-id suites)
                    caller-pub (try (basalt/hex->bytes caller) (catch #?(:clj Exception :cljs :default) _ nil))
                    sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                    suite-neg (sealed/negotiate-crypto-suite (or suites [sealed/suite-v1-chacha20poly1305])
                                                             (rendezvous-classical-suites (:crypto-suites state)))
                    valid-sig? (and (:ok? suite-neg)
                                    caller-pub sig-bytes
                                    (crypto/verify caller-pub (fressian/utf8->bytes header-str) sig-bytes))]
                (if-not valid-sig?
                  {:state state :net-envelopes [] :stdout-events []}
                  (let [pol (or (:rendezvous-policy state)
                                {:auto-accept? false :min-burn 0 :price 10 :allowlist #{} :home-node "default-home"})
                        min-burn (long (or (:min-burn pol) 0))
                        allowlist (or (:allowlist pol) #{})
                        rejected-allowlist? (and (seq allowlist) (not (contains? (set allowlist) caller)))
                        rejected-burn? (< burn min-burn)]
                    (if (or rejected-allowlist? rejected-burn?)
                      {:state state :net-envelopes [] :stdout-events []}
                      (let [clean-header (cond-> (select-keys msg [:bitecho/type :type :caller :callee :offer-hash :epoch :burn :topic :home-node :signature :crypto-suites :subnet-id])
                                           (:selected-suite suite-neg) (assoc :selected-suite (:selected-suite suite-neg))
                                           (and wire-dac (:ok? dac-check)) (assoc :dac (:dac dac-check)))
                            caller-pname (common/pubkey->petname state caller)
                            header-evt (cond-> {"event" "rendezvous-header-received"
                                                "offer_hash" offer-hash
                                                "from" caller
                                                "burn" burn
                                                "topic" topic}
                                         caller-pname (assoc "from_petname" caller-pname))]
                        (if (or (:auto-accept? pol) (:autonomous? state))
                          (let [ack-res (callee-issue-rendezvous-ack state clean-header privkey-bytes)]
                            {:state (:state ack-res)
                             :net-envelopes (:net-envelopes ack-res)
                             :stdout-events [header-evt]})
                          {:state (assoc-in state [:pending-rendezvous offer-hash] clean-header)
                           :net-envelopes []
                           :stdout-events [header-evt]})))))))))))
    (catch #?(:clj Exception :cljs :default) _
      {:state state :net-envelopes [] :stdout-events []})))

(defn handle-wire-rendezvous-ack
  "Caller receives Phase 1b :rendezvous-ack-voucher wire payload.
   Verifies callee DeliveryAck voucher, derives session keys, establishes active sealed session,
   and emits Phase 2 :rendezvous-reveal (plus any queued initial message)."
  [state msg privkey-bytes]
  (try
    (if-not (and (map? msg)
                 (string? (:caller msg)) (= (common/normalize-pubkey-hex (:caller msg)) (common/normalize-pubkey-hex (:pubkey state)))
                 (string? (:callee msg)) (common/valid-pubkey-hex? (:callee msg))
                 (string? (:offer-hash msg)) (not (str/blank? (:offer-hash msg)))
                 (string? (:callee-x25519 msg)) (not (str/blank? (:callee-x25519 msg)))
                 (string? (:signature msg)) (not (str/blank? (:signature msg)))
                 (integer? (:epoch msg))
                 (map? (:delivery-ack msg)))
      {:state state :net-envelopes [] :stdout-events []}
      (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
            st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
            network-mismatch? (or (and (string? msg-net) (string? st-net)
                                       (not= (str/trim msg-net) (str/trim st-net)))
                                  (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
        (if network-mismatch?
          {:state (common/bump-diag state :network-replay-rejected)
           :net-envelopes []
           :stdout-events []}
          (let [offer-hash (:offer-hash msg)
                outbound (get-in state [:outbound-rendezvous offer-hash])]
            (if-not (and outbound
                         (= (common/normalize-pubkey-hex (:callee msg)) (common/normalize-pubkey-hex (:callee outbound))))
              {:state state :net-envelopes [] :stdout-events []}
              (let [ack (:delivery-ack msg)
                    ack-valid? (and (map? ack)
                                    (= (:offer-hash ack) offer-hash)
                                    (= (common/normalize-pubkey-hex (:callee ack)) (common/normalize-pubkey-hex (:callee msg)))
                                    (rendezvous/verify-delivery-ack ack (:callee msg)))
                    ack-sig (str (or (:signature ack) (get ack "signature") ""))
                    callee-x25519 (:callee-x25519 msg)
                    epoch (long (:epoch msg))
                    raw-sel-suite (or (:selected-suite msg) (:suite msg))
                    sel-str (when raw-sel-suite (if (keyword? raw-sel-suite) (name raw-sel-suite) (str raw-sel-suite)))
                    offered-suites (set (map #(if (keyword? %) (name %) (str %))
                                             (rendezvous-classical-suites (:crypto-suites outbound))))
                    suite-valid? (if sel-str
                                   (and (not (sealed/hybrid-suite? sel-str))
                                        (contains? offered-suites sel-str)
                                        (contains? sealed/supported-crypto-suites sel-str))
                                   (contains? offered-suites sealed/suite-v1-chacha20poly1305))
                    effective-suite (or sel-str sealed/suite-v1-chacha20poly1305)
                    ack-str (canonical-rendezvous-ack-str (:caller msg) (:callee msg) offer-hash callee-x25519 epoch ack-sig sel-str)
                    callee-pub (try (basalt/hex->bytes (:callee msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                    sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                    sig-valid? (and suite-valid?
                                    callee-pub sig-bytes
                                    (crypto/verify callee-pub (fressian/utf8->bytes ack-str) sig-bytes))]
                (if-not (and ack-valid? sig-valid?)
                  {:state state :net-envelopes [] :stdout-events []}
                  (let [session-id (:session-id outbound)
                        callee-eph (try (basalt/hex->bytes callee-x25519) (catch #?(:clj Exception :cljs :default) _ nil))
                        keys (when callee-eph
                               (sealed/derive-session-keys (:caller-x25519-priv outbound) callee-eph
                                                           (:caller outbound) (:callee outbound)
                                                           offer-hash :initiator))]
                    (if-not keys
                      {:state state :net-envelopes [] :stdout-events []}
                      (let [sub-id (str (or (:subnet-id outbound) (:subnet-id state) "global"))
                            reveal-str (canonical-rendezvous-reveal-str session-id (:pubkey state) (:callee outbound)
                                                                        offer-hash (:caller-x25519-pub outbound) (:epoch state))
                            reveal-sig (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes reveal-str)))
                            reveal-payload {:protocol-version common/current-wire-version
                                            :wire-format common/current-wire-format
                                            :subnet-id sub-id
                                            :bitecho/type :rendezvous-reveal
                                            :type :rendezvous-reveal
                                            :session-id session-id
                                            :caller (:pubkey state)
                                            :callee (:callee outbound)
                                            :offer-hash offer-hash
                                            :caller-x25519 (:caller-x25519-pub outbound)
                                            :epoch (:epoch state)
                                            :signature reveal-sig}
                            reveal-env (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload reveal-payload) 500 sub-id)
                            initial-text (:initial-text outbound)
                            [session-with-tx net-envs]
                            (if (and initial-text (not (str/blank? initial-text)))
                              (let [text-bytes (fressian/utf8->bytes initial-text)
                                    seq-num 1
                                    ;; Q5 §4 rendezvous exemption: 2-phase rendezvous uses X25519 without ML-KEM until rendezvous PQC upgrade.
                                    sealed-m (sealed/seal-message (:tx-key keys) seq-num text-bytes (fressian/utf8->bytes session-id) effective-suite)
                                    msg-payload {:protocol-version common/current-wire-version
                                                 :wire-format common/current-wire-format
                                                 :subnet-id sub-id
                                                 :bitecho/type :sealed-message
                                                 :session-id session-id
                                                 :sender (:pubkey state)
                                                 :recipient (:callee outbound)
                                                 :epoch (long (or (:epoch outbound) (:epoch state) 0))
                                                 :seq seq-num
                                                 :suite effective-suite
                                                 :nonce (basalt/bytes->hex (:nonce sealed-m))
                                                 :ciphertext (basalt/bytes->hex (:ciphertext sealed-m))}
                                    msg-env (common/build-gossip-envelope (:pubkey state) privkey-bytes (common/freeze-payload msg-payload) 500 sub-id)]
                                [{:session-id session-id
                                  :peer (:callee outbound)
                                  :role :initiator
                                  :state "open"
                                  :tx-seq seq-num
                                  :acked-seq 0
                                  :rx-high-seq 0
                                  :contiguous-rx-seq 0
                                  :replays-deduped 0
                                  :outbox-evicted 0
                                  :outbox {seq-num {:seq seq-num :msg-payload msg-payload :burn 500 :gossip-env msg-env}}
                                  :outbox-order [seq-num]
                                  :epoch (long (or (:epoch outbound) (:epoch state) 0))
                                  :tx-key (:tx-key keys)
                                  :rx-key (:rx-key keys)
                                  :suite effective-suite
                                  :replay-window (sealed/init-replay-window)}
                                 [reveal-env msg-env]])
                              [{:session-id session-id
                                :peer (:callee outbound)
                                :role :initiator
                                :state "open"
                                :tx-seq 0
                                :acked-seq 0
                                :rx-high-seq 0
                                :contiguous-rx-seq 0
                                :replays-deduped 0
                                :outbox-evicted 0
                                :outbox {}
                                :outbox-order []
                                :epoch (long (or (:epoch outbound) (:epoch state) 0))
                                :tx-key (:tx-key keys)
                                :rx-key (:rx-key keys)
                                :suite effective-suite
                                :replay-window (sealed/init-replay-window)}
                               [reveal-env]])
                            new-state (-> state
                                          (update :outbound-rendezvous dissoc offer-hash)
                                          (assoc-in [:sessions session-id] session-with-tx)
                                          (update :vouchers (fnil conj []) (reduce-kv assoc {} ack)))
                            callee-pname (common/pubkey->petname state (:callee outbound))
                            est-evt (cond-> {"event" "rendezvous-session-established"
                                             "session_id" session-id
                                             "peer" (:callee outbound)
                                             "offer_hash" offer-hash}
                                      callee-pname (assoc "peer_petname" callee-pname))]
                        {:state new-state
                         :net-envelopes net-envs
                         :stdout-events [est-evt]}))))))))))
    (catch #?(:clj Exception :cljs :default) _
      {:state state :net-envelopes [] :stdout-events []})))

(defn handle-wire-rendezvous-reveal
  "Callee receives Phase 2 :rendezvous-reveal wire payload.
   Verifies commitment binding of :caller-x25519 against Phase 1 offer-hash,
   verifies caller signature, derives matching keys, and establishes active sealed session."
  ([state msg privkey-bytes]
   (handle-wire-rendezvous-reveal state msg privkey-bytes nil))
  ([state msg privkey-bytes opts]
   (try
     (if-not (and (map? msg)
                  (string? (:session-id msg)) (not (str/blank? (:session-id msg)))
                  (string? (:caller msg)) (common/valid-pubkey-hex? (:caller msg))
                  (string? (:callee msg)) (= (common/normalize-pubkey-hex (:callee msg)) (common/normalize-pubkey-hex (:pubkey state)))
                  (string? (:offer-hash msg)) (not (str/blank? (:offer-hash msg)))
                  (string? (:caller-x25519 msg)) (not (str/blank? (:caller-x25519 msg)))
                  (string? (:signature msg)) (not (str/blank? (:signature msg)))
                  (integer? (:epoch msg)))
       {:state state :net-envelopes [] :stdout-events []}
       (let [msg-net (or (:network-uri msg) (get msg "network_uri") (get msg "network-uri"))
             st-net (or (:network-uri state) (config/resolve-network-uri (:subnet-id state)))
             network-mismatch? (or (and (string? msg-net) (string? st-net)
                                        (not= (str/trim msg-net) (str/trim st-net)))
                                   (and (= st-net "mainnet.bitecho.org") (str/blank? (str msg-net))))]
         (if network-mismatch?
           {:state (common/bump-diag state :network-replay-rejected)
            :net-envelopes []
            :stdout-events []}
           (let [offer-hash (:offer-hash msg)
                 pending (get-in state [:pending-rendezvous-accepts offer-hash])]
             (if-not (and pending
                          (= (common/normalize-pubkey-hex (:caller msg)) (common/normalize-pubkey-hex (:caller pending))))
               {:state state :net-envelopes [] :stdout-events []}
               (let [caller (:caller msg)
                     callee (:callee msg)
                     caller-x25519 (:caller-x25519 msg)
                     sid (:session-id msg)
                     header (:header pending)
                     expected-sid (hub-msg/compute-session-id caller callee caller-x25519)
                     offer-base {:session-id sid
                                 :caller caller
                                 :callee callee
                                 :caller-ephemeral-pub caller-x25519
                                 :epoch (:epoch header)
                                 :price (:burn header)
                                 :burn (:burn header)
                                 :home-node (:home-node header)
                                 :crypto-suites (:crypto-suites header)
                                 :dac (:dac header)
                                 :subnet-id (:subnet-id header)}
                     commitment-valid? (and (= sid expected-sid)
                                            (matching-offer-hash? offer-base state offer-hash))]
                 (if-not commitment-valid?
                   {:state state :net-envelopes [] :stdout-events []}
                   (let [reveal-str (canonical-rendezvous-reveal-str sid caller callee offer-hash caller-x25519 (long (:epoch msg)))
                         caller-pub (try (basalt/hex->bytes caller) (catch #?(:clj Exception :cljs :default) _ nil))
                         sig-bytes (try (basalt/hex->bytes (:signature msg)) (catch #?(:clj Exception :cljs :default) _ nil))
                         sig-valid? (and caller-pub sig-bytes
                                         (crypto/verify caller-pub (fressian/utf8->bytes reveal-str) sig-bytes))]
                     (if-not sig-valid?
                       {:state state :net-envelopes [] :stdout-events []}
                       (let [caller-eph (try (basalt/hex->bytes caller-x25519) (catch #?(:clj Exception :cljs :default) _ nil))
                             keys (when caller-eph
                                    (sealed/derive-session-keys (:callee-x25519-priv pending) caller-eph
                                                                caller callee offer-hash :responder))]
                         (if-not keys
                           {:state state :net-envelopes [] :stdout-events []}
                           (let [session-entry {:session-id sid
                                                :peer caller
                                                :role :responder
                                                :state "open"
                                                :tx-seq 0
                                                :acked-seq 0
                                                :rx-high-seq 0
                                                :contiguous-rx-seq 0
                                                :replays-deduped 0
                                                :outbox-evicted 0
                                                :outbox {}
                                                :outbox-order []
                                                :epoch (long (or (:epoch header) (:epoch state) 0))
                                                :tx-key (:tx-key keys)
                                                :rx-key (:rx-key keys)
                                                :suite (or (:selected-suite pending) (:selected-suite header) (first (:crypto-suites header)) sealed/suite-v1-chacha20poly1305)
                                                :replay-window (sealed/init-replay-window)}
                                 new-state (-> state
                                               (update :pending-rendezvous-accepts dissoc offer-hash)
                                               (assoc-in [:sessions sid] session-entry))
                                 caller-pname (common/pubkey->petname state caller)
                                 est-evt (cond-> {"event" "rendezvous-session-established"
                                                  "session_id" sid
                                                  "peer" caller
                                                  "offer_hash" offer-hash}
                                           caller-pname (assoc "peer_petname" caller-pname))
                                 early-msgs (get-in state [:early-sealed-messages sid] [])
                                 state-after-clear (update new-state :early-sealed-messages dissoc sid)
                                 [final-state replayed-envs replayed-events]
                                 (reduce (fn [[cur-st acc-envs acc-evts] early-msg]
                                           (let [res (handle-wire-sealed-msg cur-st early-msg privkey-bytes opts)]
                                             [(:state res)
                                              (into acc-envs (:net-envelopes res))
                                              (into acc-evts (:stdout-events res))]))
                                         [state-after-clear [] [est-evt]]
                                         early-msgs)]
                             {:state final-state
                              :net-envelopes replayed-envs
                              :stdout-events replayed-events}))))))))))))
     (catch #?(:clj Exception :cljs :default) _
       {:state state :net-envelopes [] :stdout-events []}))))

;; =============================================================================
;; Mounted Kernel Adapter (`[:durable :hub/session]`)
;; =============================================================================

(defn- lift-hub-result
  [prev-slice res privkey-bytes]
  (let [next-slice (or (:state res) prev-slice)
        [_ lifted-fx] (fx/lift-light-result (common/sanitize-hub-result res privkey-bytes))
        extra-diag (common/diag-delta-effects prev-slice next-slice lifted-fx {:source :hub/session :exclude-keys #{:dropped}})
        final-fx (common/strip-secret-keys (into (vec lifted-fx) extra-diag) privkey-bytes)]
    [next-slice final-fx]))

(defn- dispatch-session-hub
  [slice event]
  (let [st (or slice {})
        action (:action event)
        cmd (or (:cmd event) {})
        msg (or (:msg event) {})
        opts (or (:opts event) {})
        sk (:privkey-bytes event)]
    (case action
      :exec-register-home-set
      (lift-hub-result st (exec-register-home-set st cmd sk opts) sk)

      :exec-rendezvous-policy
      (lift-hub-result st (exec-rendezvous-policy st cmd) sk)

      :exec-rendezvous-offer
      (lift-hub-result st (exec-rendezvous-offer st cmd sk) sk)

      :exec-rendezvous-accept
      (lift-hub-result st (exec-rendezvous-accept st cmd sk) sk)

      :exec-offer
      (let [raw-act (or (get cmd "action") (:action cmd))
            offer-action (when (some? raw-act) (str/lower-case (str/trim (str raw-act))))]
        (cond
          (or (nil? offer-action) (#{"" "offer" "create"} offer-action))
          (lift-hub-result st (exec-offer st cmd sk opts) sk)

          (= "accept" offer-action)
          (lift-hub-result st (exec-accept st cmd sk) sk)

          :else
          (lift-hub-result st
                           {:state (common/bump-diag st :invalid-offer-action)
                            :response {"ok" false "error" "invalid-offer-action" "action" offer-action}
                            :net-envelopes []
                            :stdout-events []}
                           sk)))

      :exec-accept
      (lift-hub-result st (exec-accept st cmd sk) sk)

      :exec-p2p-offer
      (lift-hub-result st (exec-p2p-offer st cmd sk) sk)

      :exec-p2p-answer
      (lift-hub-result st (exec-p2p-answer st cmd sk) sk)

      :retransmit-unacked-outbox
      (lift-hub-result st
                       (retransmit-unacked-outbox st
                                                  (:session-id event)
                                                  (long (or (:now-ms event) 0))
                                                  (long (or (:rto-ms event) 0))
                                                  sk
                                                  opts)
                       sk)

      :exec-retransmit-outbox
      (lift-hub-result st (exec-retransmit-outbox st cmd sk opts) sk)

      :prepare-send
      (lift-hub-result st (prepare-send st cmd sk) sk)

      :commit-delivery-outcome
      (lift-hub-result st (commit-delivery-outcome st (or (:intent event) {}) (or (:outcome event) {}) opts) sk)

      :exec-send
      (lift-hub-result st (exec-send st cmd sk) sk)

      :exec-inbox
      (lift-hub-result st (exec-inbox st cmd) sk)

      :exec-close
      (lift-hub-result st (exec-close st cmd sk opts) sk)

      :handle-wire-offer
      (lift-hub-result st (handle-wire-offer st msg sk) sk)

      :handle-wire-accept
      (lift-hub-result st (handle-wire-accept st msg sk) sk)

      :handle-wire-sealed-msg
      (lift-hub-result st (handle-wire-sealed-msg st msg sk opts) sk)

      :handle-wire-session-ack
      (lift-hub-result st (handle-wire-session-ack st msg sk) sk)

      :handle-wire-close
      (lift-hub-result st (handle-wire-close st msg opts) sk)

      :handle-wire-rendezvous-header
      (lift-hub-result st (handle-wire-rendezvous-header st msg sk) sk)

      :handle-wire-rendezvous-ack
      (lift-hub-result st (handle-wire-rendezvous-ack st msg sk) sk)

      :handle-wire-rendezvous-reveal
      (lift-hub-result st (handle-wire-rendezvous-reveal st msg sk opts) sk)

      [st [{:fx/type :fx/diagnose
            :code :unknown-session-hub-op
            :action action}]])))

(def mount-session-hub
  "Kernel-mounted pure Session, Rendezvous, P2P Offer/Answer, Outbox & Wire Session Hub lens
   over `[:durable :hub/session]`."
  (fx/mount [:durable :hub/session] dispatch-session-hub))
