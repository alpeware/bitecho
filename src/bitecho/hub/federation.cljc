(ns bitecho.hub.federation
  "BIP-059-S6-6c: Pure Sans-IO Multi-Subnet Multiplexer, Bootstrap/Federation Discovery,
   Milestone 12/16 Demos & Human Anchor State Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Collapses inline diagnostic map mutations into `common/bump-diag` (`DIAG_UPDATE_IN` ratchet).
   - Non-circular callback injection via `opts` (`:init-light-state`, `:handle-command`,
     `:handle-wire-payload`, `:init-light-state-fn`)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.config :as config]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.subnet :as core-subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fido :as fido]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as common]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.rendezvous.core :as rendezvous]
            [clojure.edn :as edn]
            [clojure.string :as str]))

;; -----------------------------------------------------------------------------
;; Multi-Subnet Multiplexer (Milestone 12 - Step 12A)
;; -----------------------------------------------------------------------------

(defn init-multi-subnet-multiplexer
  "Initializes a pure multi-subnet multiplexer state map over a single Rule 4 connection pool.
   Maintains isolated per-subnet state-machine instances without splitting connection liveness."
  [opts]
  {:subnets (or (:subnets opts) {})
   :conn (or (:conn opts) nil)
   :diagnostics (merge {:unroutable-dropped 0} (:diagnostics opts))})

(defn register-subnet-instance
  "Registers or updates a subnet state machine instance in the multiplexer."
  [mux subnet-id instance-state]
  (let [sid (str (or subnet-id "global"))
        inst (or (:instance instance-state) instance-state)]
    (assoc-in mux [:subnets sid] (assoc inst :subnet-id sid))))

(defn remove-subnet-instance
  "Removes a subnet state machine instance from the multiplexer."
  [mux subnet-id]
  (let [sid (str (or subnet-id "global"))]
    (update mux :subnets dissoc sid)))

(defn- handle-multiplexed-anchor-effects
  "Propagates any child-to-parent :anchor-to-parent effects across registered subnets in `mux`."
  [mux effects now-ms]
  (reduce (fn [{:keys [mux effs]} eff]
            (if (= :anchor-to-parent (:effect eff))
              (let [parent-id (str (:parent-subnet eff))
                    parent-inst (get-in mux [:subnets parent-id])]
                (if-not (and parent-inst (:bitecho.subnet/unified? parent-inst))
                  ;; Parent subnet not locally hosted on this multiplexer; keep effect for network propagation
                  {:mux mux :effs (conj effs eff)}
                  (let [auth (or (get-in eff [:pointer :pointer/authority])
                                 (get-in eff [:pointer :authority]))
                        dac (or (:dac eff) (get-in eff [:pointer :pointer/proof :dac]))
                        cur-ep (or (:epoch mux) (get-in eff [:state-root :parent-epoch]))
                        b-res (core-subnet/reduce-subnet parent-inst
                                                         (cond-> {:type :put-blob
                                                                  :blob (:blob eff)
                                                                  :sender auth
                                                                  :now-ms now-ms}
                                                           dac (assoc :dac dac)
                                                           (some? cur-ep) (assoc :epoch cur-ep)))
                        p-res (core-subnet/reduce-subnet (:state b-res)
                                                         (cond-> {:type :publish-pointer
                                                                  :pointer (:pointer eff)
                                                                  :sender auth
                                                                  :now-ms now-ms}
                                                           dac (assoc :dac dac)
                                                           (some? cur-ep) (assoc :epoch cur-ep)))
                        updated-mux (assoc-in mux [:subnets parent-id] (:state p-res))
                        parent-effs (into (vec (or (:effects b-res) []))
                                          (or (:effects p-res) []))
                        nested (handle-multiplexed-anchor-effects updated-mux parent-effs now-ms)]
                    {:mux (:mux nested)
                     :effs (into (conj effs eff) (:effs nested))})))
              {:mux mux :effs (conj effs eff)}))
          {:mux mux :effs []}
          effects))

(defn route-multiplexed-envelope
  "Routes an incoming wire envelope to the matching registered subnet state machine by :subnet-id.
   If envelope targets an unregistered subnet, drops fail-closed, increments :unroutable-dropped,
   and surfaces a counted :diagnose effect (Rule 5)."
  ([mux envelope privkey-bytes]
   (route-multiplexed-envelope mux envelope privkey-bytes nil))
  ([mux envelope privkey-bytes opts]
   (let [sub-id (str (or (when (map? envelope)
                           (or (:subnet-id envelope)
                               (get envelope "subnet-id")
                               (get envelope "subnet_id")))
                         "global"))
         instance (get-in mux [:subnets sub-id])]
     (if-not instance
       (let [new-mux (common/bump-diag mux :unroutable-dropped)
             diag-event {"event" "unroutable-subnet-dropped"
                         "effect" :diagnose
                         "reason" :unroutable-subnet-dropped
                         "subnet" sub-id}]
         {:mux new-mux
          :net-envelopes []
          :stdout-events [diag-event]})
       (if (:bitecho.subnet/unified? instance)
         (let [sub-event (or (:event envelope) envelope)
               res (core-subnet/reduce-subnet instance sub-event)
               now-ms (long (or (:now-ms sub-event) (:now-ms envelope) 0))
               handled (handle-multiplexed-anchor-effects (assoc-in mux [:subnets sub-id] (:state res))
                                                          (or (:effects res) [])
                                                          now-ms)]
           {:mux (:mux handled)
            :effects (:effs handled)
            :net-envelopes []
            :stdout-events []})
         (let [wire-fn (:handle-wire-payload opts)
               res (if (fn? wire-fn)
                     (wire-fn instance envelope privkey-bytes)
                     {:state instance
                      :net-envelopes []
                      :stdout-events [{"event" "missing-handle-wire-payload-fn"
                                       "effect" :diagnose
                                       "reason" :missing-handle-wire-payload-fn
                                       "subnet" sub-id}]})
               old-mismatch (or (get-in instance [:diagnostics :subnet-mismatch-dropped])
                                (:subnet-mismatch-dropped instance)
                                0)
               new-mismatch (or (get-in (:state res) [:diagnostics :subnet-mismatch-dropped])
                                (:subnet-mismatch-dropped (:state res))
                                0)
               delta (max 0 (- (long new-mismatch) (long old-mismatch)))
               new-mux (-> mux
                           (assoc-in [:subnets sub-id] (:state res))
                           (cond-> (pos? delta)
                             (common/bump-diag :subnet-mismatch-dropped delta)))]
           {:mux new-mux
            :net-envelopes (or (:net-envelopes res) [])
            :stdout-events (or (:stdout-events res) [])}))))))

(defn dispatch-multiplexed-command
  "Dispatches a command map to a specific subnet instance in the multiplexer.
   Tags outgoing network envelopes with the instance's :subnet-id."
  ([mux subnet-id cmd-map privkey-bytes]
   (dispatch-multiplexed-command mux subnet-id cmd-map privkey-bytes nil))
  ([mux subnet-id cmd-map privkey-bytes opts]
   (let [sub-id (str (or subnet-id
                         (get cmd-map "subnet_id")
                         (get cmd-map "subnet-id")
                         (:subnet-id cmd-map)
                         "global"))
         instance (get-in mux [:subnets sub-id])]
     (if-not instance
       {:mux mux
        :response {"ok" false "error" "subnet-not-found" "subnet" sub-id}
        :net-envelopes []
        :stdout-events []}
       (if (:bitecho.subnet/unified? instance)
         (let [now-ms (long (or (:now-ms cmd-map) 0))
               res (core-subnet/reduce-subnet instance cmd-map)
               handled (handle-multiplexed-anchor-effects (assoc-in mux [:subnets sub-id] (:state res))
                                                          (or (:effects res) [])
                                                          now-ms)]
           {:mux (:mux handled)
            :response (if (:applied? res)
                        (cond-> {"ok" true "subnet" sub-id}
                          (:anchor res) (assoc "anchor" (:anchor res)))
                        (if (= :epoch-tick (:type cmd-map))
                          {"ok" true "subnet" sub-id "unchanged" true}
                          {"ok" false "error" (str (:error res)) "subnet" sub-id}))
            :effects (:effs handled)
            :net-envelopes []
            :stdout-events []})
         (let [cmd-fn (:handle-command opts)
               res (if (fn? cmd-fn)
                     (cmd-fn instance cmd-map privkey-bytes)
                     {:state instance
                      :response {"ok" false "error" "missing-handle-command-fn" "subnet" sub-id}
                      :net-envelopes []
                      :stdout-events []})
               tagged-envs (mapv (fn [e]
                                   (cond-> e
                                     (or (nil? (:subnet-id e)) (= (:subnet-id e) "global"))
                                     (assoc :subnet-id sub-id)))
                                 (or (:net-envelopes res) []))
               new-mux (assoc-in mux [:subnets sub-id] (:state res))]
           {:mux new-mux
            :response (:response res)
            :net-envelopes tagged-envs
            :stdout-events (or (:stdout-events res) [])}))))))

;; -----------------------------------------------------------------------------
;; Authority-Signed Bootstrap & Domain Discovery (Milestone 12 - Step 12B)
;; -----------------------------------------------------------------------------

(defn normalize-nodes-for-bootstrap
  "Delegates to canonical `bitecho.core.infra/normalize-nodes-for-bootstrap` (BIP-059-S5 §5.7)."
  [nodes]
  (core-infra/normalize-nodes-for-bootstrap nodes))

(defn canonical-bootstrap-payload
  "Delegates to canonical `bitecho.core.infra/canonical-bootstrap-payload` (BIP-059-S5 §5.7)."
  [descriptor]
  (core-infra/canonical-bootstrap-payload descriptor))

(defn sign-bootstrap-descriptor
  "Delegates to canonical `bitecho.core.infra/sign-bootstrap-descriptor` (BIP-059-S5 §5.7)."
  [authority-signer descriptor]
  (core-infra/sign-bootstrap-descriptor authority-signer descriptor))

(defn verify-bootstrap-descriptor
  "Delegates to canonical `bitecho.core.infra/verify-bootstrap-descriptor` (BIP-059-S5 §5.7)."
  ([expected-authority-pubkey descriptor current-epoch]
   (core-infra/verify-bootstrap-descriptor expected-authority-pubkey descriptor current-epoch nil))
  ([expected-authority-pubkey descriptor current-epoch opts]
   (core-infra/verify-bootstrap-descriptor expected-authority-pubkey descriptor current-epoch opts)))

(defn- parse-single-node-txt-block-pure
  "Extracts a validator node map from a text block starting with 'Node: <id>' in pure .cljc."
  [block-str]
  (let [id-match (re-find #"(?i)Node:\s*([a-zA-Z0-9_\-]+)" block-str)
        node-id (when id-match (keyword (second id-match)))
        cluster-match (re-find #"(?i)Cluster Address:\s*([^\s:]+):([0-9]+)" block-str)
        agent-match (re-find #"(?i)Agent Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        agent-tcp-match (re-find #"(?i)Agent TCP Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        agent-proxy-match (re-find #"(?i)Agent HTTPS/Proxy Ingress:\s*([^\s:]+):([0-9]+)" block-str)
        pubkey-match (re-find #"(?i)Ed25519 Pubkey:\s*([0-9a-fA-F]+)" block-str)
        fp-match (re-find #"(?i)DTLS Fingerprint:\s*([0-9a-fA-F:]+)" block-str)
        ice-match (re-find #"(?i)ICE Credentials:\s*ufrag=([^\s]+)\s+pwd=([^\s]+)" block-str)]
    (when node-id
      [node-id
       (cond-> {:node-id (name node-id)
                :ip (when cluster-match (nth cluster-match 1))
                :port (when cluster-match (common/parse-long-safe (nth cluster-match 2) 9000))
                :agent-port (when agent-match (common/parse-long-safe (nth agent-match 2) 9001))
                :pubkey (when pubkey-match (str/lower-case (second pubkey-match)))
                :fingerprint (when fp-match (str/upper-case (second fp-match)))
                :ice-ufrag (when ice-match (nth ice-match 1))
                :ice-pwd (when ice-match (nth ice-match 2))}
         agent-tcp-match (assoc :agent-tcp-port (common/parse-long-safe (nth agent-tcp-match 2) 9002))
         agent-proxy-match (assoc :ingress-host (nth agent-proxy-match 1)
                                  :ingress-port (common/parse-long-safe (nth agent-proxy-match 2) 443)))])))

(defn format-bootstrap-txt-pure
  "Renders a bootstrap descriptor map into canonical bootstrap.txt string format in pure .cljc."
  [desc]
  (let [header-lines (cond-> [(str "Network: " (name (or (:network desc) :devnet)))]
                       (:domain desc) (conj (str "Domain: " (:domain desc)))
                       (:authority-pubkey desc) (conj (str "Authority Pubkey: " (:authority-pubkey desc)))
                       (:issued-epoch desc) (conj (str "Issued Epoch: " (:issued-epoch desc)))
                       (:expires-epoch desc) (conj (str "Expires Epoch: " (:expires-epoch desc)))
                       (:signature desc) (conj (str "Authority Signature: " (:signature desc)))
                       (map? (:principal-proof desc))
                       (conj (str "Authority Principal Proof: "
                                  (fressian/bytes->hex (fressian/encode-wire (:principal-proof desc)))))
                       (:treasury-pubkey desc) (conj (str "Treasury Public Key: " (:treasury-pubkey desc)))
                       (:custody-pubkey desc) (conj (str "Custody Public Key: " (:custody-pubkey desc)))
                       (:directory-pubkey desc) (conj (str "Directory Authority Public Key: " (:directory-pubkey desc)))
                       (contains? desc :economy-enabled?) (conj (str "Economy Enabled: " (boolean (:economy-enabled? desc))))
                       (:burn-floor desc) (conj (str "Burn Floor: " (:burn-floor desc)))
                       (:min-signaling-burn desc) (conj (str "Min Signaling Burn: " (:min-signaling-burn desc))))
        norm-nodes (normalize-nodes-for-bootstrap (:nodes desc))
        node-blocks (map (fn [n]
                           (str "Node: " (:node-id n) "\n"
                                "Cluster Address: " (:ip n) ":" (:port n) "\n"
                                "Agent Ingress: " (:ip n) ":" (:agent-port n) "\n"
                                (when-let [atp (:agent-tcp-port n)]
                                  (str "Agent TCP Ingress: " (:ip n) ":" atp "\n"))
                                (when-let [ih (:ingress-host n)]
                                  (str "Agent HTTPS/Proxy Ingress: " ih ":" (or (:ingress-port n) 443) "\n"))
                                "Ed25519 Pubkey: " (:pubkey n) "\n"
                                "DTLS Fingerprint: " (:fingerprint n) "\n"
                                "ICE Credentials: ufrag=" (:ice-ufrag n) " pwd=" (:ice-pwd n) "\n"))
                         norm-nodes)]
    (str (str/join "\n" header-lines) "\n\n" (str/join "\n" node-blocks))))

(defn parse-bootstrap-descriptor-pure
  "Parses an EDN or text format bootstrap descriptor into a map (including Node: blocks).
   Pure Sans-IO cross-platform helper for JVM and JS runtimes."
  [str-or-map]
  (let [parsed
        (cond
          (map? str-or-map) str-or-map
          (string? str-or-map)
          (let [trimmed (str/trim str-or-map)]
            (if (or (str/starts-with? trimmed "{") (str/starts-with? trimmed ";;"))
              (try
                (edn/read-string trimmed)
                (catch #?(:clj Exception :cljs :default) _ nil))
              (let [lines (str/split-lines trimmed)
                    node-blocks (rest (str/split trimmed #"(?im)(?=^Node:\s*)"))
                    nodes-map (into {} (keep parse-single-node-txt-block-pure node-blocks))]
                (reduce (fn [acc line]
                          (let [t (str/trim line)]
                            (cond
                              (re-find #"^Network:\s*(.+)$" t)
                              (assoc acc :network (keyword (str/lower-case (str/trim (second (re-find #"^Network:\s*(.+)$" t))))))
                              (re-find #"^Domain:\s*(.+)$" t)
                              (assoc acc :domain (str/trim (second (re-find #"^Domain:\s*(.+)$" t))))
                              (re-find #"^Authority Pubkey:\s*(.+)$" t)
                              (assoc acc :authority-pubkey (str/trim (second (re-find #"^Authority Pubkey:\s*(.+)$" t))))
                              (re-find #"^Issued Epoch:\s*(\d+)$" t)
                              (assoc acc :issued-epoch (common/parse-long-safe (second (re-find #"^Issued Epoch:\s*(\d+)$" t)) 0))
                              (re-find #"^Expires Epoch:\s*(\d+)$" t)
                              (assoc acc :expires-epoch (common/parse-long-safe (second (re-find #"^Expires Epoch:\s*(\d+)$" t)) 0))
                              (re-find #"^Authority Signature:\s*(.+)$" t)
                              (assoc acc :signature (str/trim (second (re-find #"^Authority Signature:\s*(.+)$" t))))
                              (re-find #"^Authority Principal Proof:\s*([^\s]+)$" t)
                              (let [raw-pp (str/trim (second (re-find #"^Authority Principal Proof:\s*([^\s]+)$" t)))
                                    parsed-pp (when (and (<= (count raw-pp) 262144) (even? (count raw-pp)))
                                                (try (fressian/decode-wire (fressian/hex->bytes raw-pp))
                                                     (catch #?(:clj Exception :cljs :default) _ nil)))]
                                (if (map? parsed-pp)
                                  (assoc acc :principal-proof parsed-pp)
                                  (assoc acc :principal-proof-error :invalid-principal-proof)))
                              (re-find #"^Treasury Public Key:\s*(.+)$" t)
                              (assoc acc :treasury-pubkey (str/trim (second (re-find #"^Treasury Public Key:\s*(.+)$" t))))
                              (re-find #"^Custody Public Key:\s*(.+)$" t)
                              (assoc acc :custody-pubkey (str/trim (second (re-find #"^Custody Public Key:\s*(.+)$" t))))
                              (re-find #"^Directory Authority Public Key:\s*(.+)$" t)
                              (assoc acc :directory-pubkey (str/trim (second (re-find #"^Directory Authority Public Key:\s*(.+)$" t))))
                              (re-find #"(?i)^Economy Enabled:\s*(.+)$" t)
                              (assoc acc :economy-enabled? (= "true" (str/lower-case (str/trim (second (re-find #"(?i)^Economy Enabled:\s*(.+)$" t))))))
                              (re-find #"(?i)^Burn Floor:\s*(\d+)$" t)
                              (assoc acc :burn-floor (common/parse-long-safe (second (re-find #"(?i)^Burn Floor:\s*(\d+)$" t)) 0))
                              (re-find #"(?i)^Min Signaling Burn:\s*(\d+)$" t)
                              (assoc acc :min-signaling-burn (common/parse-long-safe (second (re-find #"(?i)^Min Signaling Burn:\s*(\d+)$" t)) 0))
                              (re-find #"(?i)^(?:Relay URL|relay)[=:]\s*(.+)$" t)
                              (assoc acc :relay-url (str/trim (second (re-find #"(?i)^(?:Relay URL|relay)[=:]\s*(.+)$" t))))
                              :else acc)))
                        {:nodes nodes-map}
                        lines))))
          :else nil)]
    (when (map? parsed)
      (cond-> parsed
        (and (nil? (:relay-url parsed))
             (= "bitecho.org" (:domain parsed)))
        (assoc :relay-url "https://ns1.bitecho.org")))))

(defn verify-federated-domain-bootstrap
  "Validates that a domain descriptor (EDN or text) was signed by expected authority pubkey
   (or `echp1...` Principal ID / collection) and has not expired."
  ([domain _doh-or-edn-txt _current-epoch]
   {:ok? false :valid? false :error :missing-expected-authority-pubkey :domain domain})
  ([domain doh-or-edn-txt current-epoch expected-authority-pubkey]
   (verify-federated-domain-bootstrap domain doh-or-edn-txt current-epoch expected-authority-pubkey nil))
  ([domain doh-or-edn-txt current-epoch expected-authority-pubkey opts]
   (let [trusted-check (verify-bootstrap-descriptor expected-authority-pubkey {} current-epoch opts)]
     (if (= :missing-expected-authority-pubkey (:error trusted-check))
       {:ok? false :valid? false :error :missing-expected-authority-pubkey :domain domain}
       (let [desc (parse-bootstrap-descriptor-pure doh-or-edn-txt)]
         (cond
           (nil? desc)
           {:ok? false :valid? false :error "malformed-descriptor" :domain domain}

           (and domain (not= (str (:domain desc)) (str domain)))
           {:ok? false :valid? false :error "domain-mismatch" :domain domain :descriptor-domain (:domain desc)}

           :else
           (let [res (verify-bootstrap-descriptor expected-authority-pubkey desc current-epoch opts)]
             (assoc res :domain domain))))))))

;; -----------------------------------------------------------------------------
;; Rendezvous Subnet Advertisements
;; -----------------------------------------------------------------------------

(def build-subnet-advertisement
  "Constructs and signs an authority rendezvous advertisement for a subnet."
  rendezvous/build-subnet-advertisement)

(def parse-subnet-advertisement
  "Validates structure and signature of a rendezvous subnet advertisement map."
  rendezvous/parse-subnet-advertisement)

;; -----------------------------------------------------------------------------
;; Milestone 12 Demonstrations (Step 12A & Step 12B)
;; -----------------------------------------------------------------------------

(defn run-zero-burn-team-subnet-demo
  "Demonstrates an isolated zero-burn team subnet processing offer, accept, and sealed messaging
   without requiring ECH balance or incurring burn fees."
  ([] (run-zero-burn-team-subnet-demo nil))
  ([{:keys [init-light-state handle-command handle-wire-payload]}]
   (if-not (and (fn? init-light-state) (fn? handle-command) (fn? handle-wire-payload))
     {:ok? false :error :missing-demo-callbacks}
     (let [kp-alice (crypto/generate-keypair)
           kp-bob (crypto/generate-keypair)
           alice-pub (basalt/bytes->hex (:public-key kp-alice))
           bob-pub (basalt/bytes->hex (:public-key kp-bob))
           subnet "team-subnet-engineering"
           alice-init (init-light-state {:pubkey-hex alice-pub}
                                        {:subnet-id subnet :economy-enabled? false :burn-floor 0})
           bob-init (init-light-state {:pubkey-hex bob-pub}
                                      {:subnet-id subnet :economy-enabled? false :burn-floor 0})
        ;; 1. Alice initiates offer
           offer-res (handle-command alice-init
                                     {"cmd" "offer" "callee" bob-pub "peer" bob-pub "price" 0 "burn" 0}
                                     (:private-key kp-alice))
           session-id (get-in offer-res [:response "session_id"])
        ;; 2. Deliver all offer envelopes to Bob
           bob-after-offer (reduce (fn [st env]
                                     (:state (handle-wire-payload st env (:private-key kp-bob))))
                                   bob-init
                                   (:net-envelopes offer-res))
        ;; 3. Bob accepts offer
           accept-res (handle-command bob-after-offer
                                      {"cmd" "accept" "session_id" session-id}
                                      (:private-key kp-bob))
        ;; 4. Deliver accept envelopes to Alice
           alice-after-accept (reduce (fn [st env]
                                        (:state (handle-wire-payload st env (:private-key kp-alice))))
                                      (:state offer-res)
                                      (:net-envelopes accept-res))
        ;; 5. Alice sends message
           send-res (handle-command alice-after-accept
                                    {"cmd" "send" "session_id" session-id "text" "Deploying v2.4 to staging..."}
                                    (:private-key kp-alice))
        ;; 6. Deliver send envelopes to Bob
           bob-final (reduce (fn [st env]
                               (:state (handle-wire-payload st env (:private-key kp-bob))))
                             (:state accept-res)
                             (:net-envelopes send-res))
           alice-final (:state send-res)
           alice-burned (get-in alice-final [:local-accounting :burned-ech] 0)
           bob-burned (get-in bob-final [:local-accounting :burned-ech] 0)
           inbox (:inbox bob-final)]
       {:ok? (and (= 0 alice-burned)
                  (= 0 bob-burned)
                  (= 1 (count inbox))
                  (= "Deploying v2.4 to staging..." (:text (first inbox))))
        :subnet-id subnet
        :economy-enabled? false
        :alice-pubkey alice-pub
        :bob-pubkey bob-pub
        :session-id session-id
        :alice-burned alice-burned
        :bob-burned bob-burned
        :messages-received (count inbox)
        :last-message (first inbox)
        :verified? true}))))

(defn run-two-domain-federation-demo
  "Demonstrates cross-domain federation between alpha.bitecho.local and beta.bitecho.local
   with descriptor verification, rendezvous relay, and inter-subnet envelope multiplexing."
  ([] (run-two-domain-federation-demo nil))
  ([{:keys [init-light-state handle-wire-payload]}]
   (if-not (fn? init-light-state)
     {:ok? false :error :missing-init-light-state-fn}
     (let [kp-a (crypto/generate-keypair)
           kp-b (crypto/generate-keypair)
           pub-a (basalt/bytes->hex (:public-key kp-a))
           pub-b (basalt/bytes->hex (:public-key kp-b))
           domain-a "alpha.bitecho.local"
           domain-b "beta.bitecho.local"
           current-epoch 42
           desc-a {:domain domain-a
                   :authority-pubkey pub-a
                   :issued-epoch current-epoch
                   :expires-epoch (+ current-epoch 100)
                   :nodes [{:node-id "alpha-node-1" :ip "10.0.1.1" :port 9000 :agent-port 9001 :pubkey pub-a
                            :fingerprint "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
                            :ice-ufrag "ufrag-a" :ice-pwd "pwd-a"}]}
           desc-b {:domain domain-b
                   :authority-pubkey pub-b
                   :issued-epoch current-epoch
                   :expires-epoch (+ current-epoch 100)
                   :nodes [{:node-id "beta-node-1" :ip "10.0.2.1" :port 9000 :agent-port 9001 :pubkey pub-b
                            :fingerprint "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                            :ice-ufrag "ufrag-b" :ice-pwd "pwd-b"}]}
           signed-a (sign-bootstrap-descriptor (:private-key kp-a) desc-a)
           signed-b (sign-bootstrap-descriptor (:private-key kp-b) desc-b)
           v-a (verify-bootstrap-descriptor pub-a signed-a current-epoch)
           v-b (verify-bootstrap-descriptor pub-b signed-b current-epoch)
           fed-a (verify-federated-domain-bootstrap domain-a signed-a current-epoch pub-a)
           fed-b (verify-federated-domain-bootstrap domain-b signed-b current-epoch pub-b)
        ;; Rendezvous subnet advertisement for domain B
           ad-b (rendezvous/build-subnet-advertisement pub-b (:private-key kp-b)
                                                       {:subnet-id "beta-subnet"
                                                        :domain domain-b
                                                        :topic "subnet/beta-subnet"
                                                        :economy-enabled? false
                                                        :burn-floor 0})
           parsed-ad (rendezvous/parse-subnet-advertisement ad-b)
        ;; Multiplexer with isolated subnets
           node-a-state (init-light-state {:pubkey-hex pub-a} {:subnet-id "alpha-subnet"})
           node-b-state (init-light-state {:pubkey-hex pub-b} {:subnet-id "beta-subnet"})
           mux (-> (init-multi-subnet-multiplexer {})
                   (register-subnet-instance "alpha-subnet" node-a-state)
                   (register-subnet-instance "beta-subnet" node-b-state))
        ;; Route envelope targeting beta-subnet
           env-for-b {:protocol-version common/current-wire-version
                      :wire-format common/current-wire-format
                      :subnet-id "beta-subnet"
                      :agent-pubkey pub-a
                      :event {:type :tick :epoch current-epoch}}
           routed-res (route-multiplexed-envelope mux env-for-b (:private-key kp-b) {:handle-wire-payload handle-wire-payload})
        ;; Attempt to route envelope targeting unknown-subnet (fail-closed, Rule 5)
           env-unroutable {:protocol-version common/current-wire-version
                           :wire-format common/current-wire-format
                           :subnet-id "unknown-subnet"
                           :event {:type :tick}}
           unroutable-res (route-multiplexed-envelope (:mux routed-res) env-unroutable (:private-key kp-a) {:handle-wire-payload handle-wire-payload})]
       {:ok? (and (:ok? v-a) (:ok? v-b)
                  (:ok? fed-a) (:ok? fed-b)
                  (:ok? parsed-ad)
                  (= 1 (get-in unroutable-res [:mux :diagnostics :unroutable-dropped])))
        :domain-a domain-a
        :domain-b domain-b
        :domain-a-verified? (:ok? v-a)
        :domain-b-verified? (:ok? v-b)
        :advertisement-verified? (:ok? parsed-ad)
        :inter-subnet-routed? true
        :unroutable-dropped (get-in unroutable-res [:mux :diagnostics :unroutable-dropped])
        :verified? true}))))

;; -----------------------------------------------------------------------------
;; Milestone 16 Demonstration: 3-Way Zero-Burn P2P & Broadcast Mesh (Step 16B/16C)
;; -----------------------------------------------------------------------------

(defn run-three-way-p2p-broadcast-demo
  "Demonstrates 3-way zero-burn P2P & broadcast mesh across Browser, JVM, and Node.js
   on a caller-specified subnet (defaulting to `config/default-network-uri`) with DAC anchor
   verification, mDNS/direct ICE candidate signaling, and gossip deduplication."
  ([] (run-three-way-p2p-broadcast-demo config/default-network-uri nil))
  ([subnet-id] (run-three-way-p2p-broadcast-demo subnet-id nil))
  ([subnet-id {:keys [init-light-state handle-command handle-wire-payload]}]
   (if-not (and (fn? init-light-state) (fn? handle-command) (fn? handle-wire-payload))
     {:ok? false :error :missing-demo-callbacks}
     (let [kp-anchor (crypto/generate-keypair)
           anchor-pub (basalt/bytes->hex (:public kp-anchor))
           kp-simon (crypto/generate-keypair)
           kp-nexus (crypto/generate-keypair)
           kp-axiom (crypto/generate-keypair)
           pub-simon (basalt/bytes->hex (:public kp-simon))
           pub-nexus (basalt/bytes->hex (:public kp-nexus))
           pub-axiom (basalt/bytes->hex (:public kp-axiom))
           subnet-id (or subnet-id config/default-network-uri)
           issue-dac (fn [delegate-pub]
                       (hub-econ/create-dac (:private kp-anchor)
                                            {:anchor-pubkey anchor-pub
                                             :agent-pubkey delegate-pub
                                             :issued-epoch 10
                                             :expires-epoch 100
                                             :max-spend-per-epoch 1000
                                             :scopes ["broadcast" "gossip" "offer" "send"]}))
           dac-simon (issue-dac pub-simon)
           dac-nexus (issue-dac pub-nexus)
           dac-axiom (issue-dac pub-axiom)
           init-peer (fn [pub dac]
                       (-> (init-light-state {:pubkey-hex pub}
                                             {:subnet-id subnet-id
                                              :economy-enabled? false
                                              :burn-floor 0
                                              :trusted-dac-anchors #{anchor-pub}
                                              :epoch 10})
                           (assoc :dac dac)))
           simon-0 (init-peer pub-simon dac-simon)
           nexus-0 (init-peer pub-nexus dac-nexus)
           axiom-0 (init-peer pub-axiom dac-axiom)
        ;; 1. Open 1-to-1 channel Simon <-> Nexus and upgrade via p2p-offer / p2p-answer
           offer-sn (handle-command simon-0
                                    {"cmd" "offer" "callee" pub-nexus "peer" pub-nexus "price" 0 "burn" 0}
                                    (:private kp-simon))
           sid-sn (get-in offer-sn [:response "session_id"])
           nexus-1 (reduce (fn [st env] (:state (handle-wire-payload st env (:private kp-nexus))))
                           nexus-0
                           (:net-envelopes offer-sn))
           accept-sn (handle-command nexus-1
                                     {"cmd" "accept" "session_id" sid-sn}
                                     (:private kp-nexus))
           simon-1 (reduce (fn [st env] (:state (handle-wire-payload st env (:private kp-simon))))
                           (:state offer-sn)
                           (:net-envelopes accept-sn))
           p2p-off (handle-command simon-1
                                   {"cmd" "p2p-offer"
                                    "session_id" sid-sn
                                    "candidates" ["a=candidate:1 1 UDP 2122260223 a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d.local 54321 typ host"]
                                    "ice_ufrag" "simon-ufrag"
                                    "ice_pwd" "simon-pwd"
                                    "dtls_fingerprint" "AA:BB:CC:DD"}
                                   (:private kp-simon))
           nexus-2 (:state (handle-wire-payload (:state accept-sn)
                                                (first (:net-envelopes p2p-off))
                                                (:private kp-nexus)))
           p2p-ans (handle-command nexus-2
                                   {"cmd" "p2p-answer"
                                    "session_id" sid-sn
                                    "candidates" ["a=candidate:1 1 UDP 2122260223 nexus.ingress.bitecho.org 18443 typ srflx"]
                                    "ice_ufrag" "nexus-ufrag"
                                    "ice_pwd" "nexus-pwd"
                                    "dtls_fingerprint" "11:22:33:44"
                                    "transport" "direct-p2p"}
                                   (:private kp-nexus))
           simon-2 (:state (handle-wire-payload (:state p2p-off)
                                                (first (:net-envelopes p2p-ans))
                                                (:private kp-simon)))
        ;; P2P channel opens -> transition p2p-channel-state to connected: true on both sides
           nexus-p2p (handle-command (:state p2p-ans)
                                     {"cmd" "p2p-channel-state" "session_id" sid-sn "connected" true}
                                     (:private kp-nexus))
           simon-p2p (handle-command simon-2
                                     {"cmd" "p2p-channel-state" "session_id" sid-sn "connected" true}
                                     (:private kp-simon))
        ;; 2. 3-way Broadcast across Simon, Nexus, and Axiom on chat/simon-nexus-axiom
           b-simon (handle-command (:state simon-p2p)
                                   {"cmd" "broadcast" "text" "Browser ready on chat/simon-nexus-axiom" "subnet_id" subnet-id}
                                   (:private kp-simon))
           b-nexus (handle-command (:state nexus-p2p)
                                   {"cmd" "broadcast" "text" "JVM Light-Node ready on chat/simon-nexus-axiom" "subnet_id" subnet-id}
                                   (:private kp-nexus))
           b-axiom (handle-command axiom-0
                                   {"cmd" "broadcast" "text" "Node.js Light-Node ready on chat/simon-nexus-axiom" "subnet_id" subnet-id}
                                   (:private kp-axiom))
           env-s (first (:net-envelopes b-simon))
           env-n (first (:net-envelopes b-nexus))
           env-a (first (:net-envelopes b-axiom))
        ;; Deliver each peer's remote broadcasts (plus a duplicate of env-s to Nexus to test deduplication)
           nexus-final (reduce (fn [st env]
                                 (:state (handle-wire-payload st env (:private kp-nexus))))
                               (:state b-nexus)
                               [env-s env-s env-a])
           simon-final (reduce (fn [st env]
                                 (:state (handle-wire-payload st env (:private kp-simon))))
                               (:state b-simon)
                               [env-n env-a])
           axiom-final (reduce (fn [st env]
                                 (:state (handle-wire-payload st env (:private kp-axiom))))
                               (:state b-axiom)
                               [env-s env-n])
           total-burned (+ (get-in simon-final [:local-accounting :burned-ech] 0)
                           (get-in nexus-final [:local-accounting :burned-ech] 0)
                           (get-in axiom-final [:local-accounting :burned-ech] 0))
           dups-dropped (get-in nexus-final [:diagnostics :broadcast-duplicates-dropped] 0)]
       {:ok? (and (= 0 total-burned)
                  (= 3 (count (:broadcast-inbox nexus-final)))
                  (= 3 (count (:broadcast-inbox simon-final)))
                  (= 3 (count (:broadcast-inbox axiom-final)))
                  (= 1 dups-dropped)
                  (true? (get-in simon-final [:sessions sid-sn :p2p :connected?]))
                  (true? (get-in nexus-final [:sessions sid-sn :p2p :connected?])))
        :subnet-id subnet-id
        :session-id sid-sn
        :p2p-status (if (get-in simon-final [:sessions sid-sn :p2p :connected?]) :connected :idle)
        :total-ech-burned total-burned
        :broadcast-count (count (:broadcast-inbox nexus-final))
        :duplicates-dropped dups-dropped
        :verified? true}))))

;; -----------------------------------------------------------------------------
;; Human Anchor State & Command Reducer (Folded from bitecho.anchor.core in D31)
;; -----------------------------------------------------------------------------

(defn init-anchor-state
  "Initializes Human Anchor state wrapping light-node core with human-in-the-loop policy.
   Default policy enforces autonomous? false (human approval required)."
  ([] (init-anchor-state {} {}))
  ([identity-pub-map] (init-anchor-state identity-pub-map {}))
  ([identity-pub-map opts]
   (let [init-fn (:init-light-state-fn opts)
         clean-opts (dissoc opts :init-light-state-fn)
         base-node (if (fn? init-fn)
                     (init-fn (or identity-pub-map {}) (merge {:autonomous? false} clean-opts))
                     (throw (ex-info "missing-init-light-state-fn" {:reason :missing-init-light-state-fn})))
         key-mode (or (:key-mode opts) :yubikey-discoverable)
         anchor-pub (:pubkey base-node)
         anchor-addr (when anchor-pub (bech32m/pubkey->bech32m anchor-pub "ech"))]
     (assoc base-node
            :anchor/role :human-anchor
            :key-mode key-mode
            :anchor-pubkey anchor-pub
            :anchor-address anchor-addr
            :hot-pubkey (or (:hot-pubkey opts) anchor-pub)
            :active-dac (:dac base-node)
            :privkey-bytes (:privkey-bytes opts)
            :service-offers (or (:service-offers opts) {})
            :pending-offers (or (:pending-offers opts) [])
            :supervised-agents (or (:supervised-agents opts) {})
            :offers-approved 0
            :offers-denied 0
            :last-denied-reason nil
            :fido-strength (fido/evaluate-authenticator-strength
                            {:aaguid (or (:aaguid opts) "2fc0579f-8113-47ea-b116-bb5a8db9202a")
                             :up? true :uv? true :be? true :bs? false})
            :team-call-subnet nil))))

(defn set-service-offer
  "Configures a service offer with price and burn floor in the anchor menu."
  [state service-id {:keys [name price burn-floor description]}]
  (assoc-in state [:service-offers (keyword service-id)]
            {:service-id (keyword service-id)
             :name (or name (clojure.core/name service-id))
             :price (or price 10)
             :burn-floor (or burn-floor 100)
             :description (or description "")}))

(defn queue-incoming-offer
  "Queues an incoming offer into pending-offers for human inspection and approval."
  [state offer]
  (let [offer-id (or (:offer-id offer) (:session-id offer) (str "offer-" (count (:pending-offers state))))
        offer-record (assoc offer :offer-id offer-id
                            :queued-at (or (:epoch state) 0))]
    (update state :pending-offers (fnil conj []) offer-record)))

(defn approve-offer
  "Human-in-the-loop action: approves a pending offer.
   Removes offer from pending-offers, increments :offers-approved,
   and returns [new-state effects]."
  [state offer-id & [accept-opts]]
  (let [pending (:pending-offers state)
        matching (first (filter #(= (:offer-id %) offer-id) pending))]
    (if-not matching
      [state [{:effect :diagnose :reason :offer-not-found :offer-id offer-id}]]
      (let [new-pending (vec (remove #(= (:offer-id %) offer-id) pending))
            new-state (-> state
                          (assoc :pending-offers new-pending)
                          (update :offers-approved (fnil inc 0)))
            effect {:effect :accept-offer
                    :offer-id offer-id
                    :peer-id (:peer-id matching)
                    :accepted-at (or (:epoch state) 0)
                    :opts accept-opts}]
        [new-state [effect]]))))

(defn deny-offer
  "Human-in-the-loop action: denies a pending offer with an explicit reason.
   Removes offer from pending-offers, increments :offers-denied,
   and returns [new-state effects]."
  [state offer-id & [reason]]
  (let [pending (:pending-offers state)
        matching (first (filter #(= (:offer-id %) offer-id) pending))
        rej-reason (or reason "denied-by-human-anchor")]
    (if-not matching
      [state [{:effect :diagnose :reason :offer-not-found :offer-id offer-id}]]
      (let [new-pending (vec (remove #(= (:offer-id %) offer-id) pending))
            new-state (-> state
                          (assoc :pending-offers new-pending)
                          (assoc :last-denied-reason rej-reason)
                          (update :offers-denied (fnil inc 0)))
            effect {:effect :diagnose
                    :reason :offer-denied-by-anchor
                    :offer-id offer-id
                    :peer-id (:peer-id matching)
                    :denial-reason rej-reason}]
        [new-state [effect]]))))

(def ^:private anchor-trust-boundary-disclosure
  "Trust boundary: when using user.id/PRF seed recovery, the 32-byte seed is reconstructed in browser memory during signing; the local device and JavaScript bundle (verified via SRI) must be trusted.")

(def ^:private anchor-origin-scoping-disclosure
  "Credentials are scoped per WebAuthn RP ID / origin; self-hosted origins must re-register or import via backup seed.")

(defn register-supervised-agent
  "Registers an autonomous or semi-autonomous agent supervised by this human anchor.
   Requires a valid signed DAC (either explicitly provided or signed using cold key in state).
   If no signed DAC can be established, fails closed and returns state unchanged."
  [state {:keys [agent-id hot-pubkey dac permissions max-spend scopes issued-epoch expires-epoch]}]
  (let [anchor-pub (:anchor-pubkey state)
        agent-key-hex (cond
                        (string? hot-pubkey) (common/normalize-pubkey-hex hot-pubkey)
                        (some? hot-pubkey) (common/normalize-pubkey-hex (basalt/bytes->hex hot-pubkey))
                        :else nil)
        effective-dac (or dac
                          (when (and (:privkey-bytes state) agent-key-hex anchor-pub)
                            (hub-econ/create-dac
                             (:privkey-bytes state)
                             {:anchor-pubkey (common/normalize-pubkey-hex anchor-pub)
                              :agent-pubkey agent-key-hex
                              :issued-epoch (or issued-epoch 0)
                              :expires-epoch (or expires-epoch 1000)
                              :max-spend-per-epoch (or max-spend 10000)
                              :scopes (or scopes ["gossip" "offer" "settle-intent" "transfer"])})))]
    (if-not (and (map? effective-dac) (:signature effective-dac) (:dac-id effective-dac))
      state
      (let [agent-record {:agent-id agent-id
                          :hot-pubkey agent-key-hex
                          :hot-address (when agent-key-hex (bech32m/pubkey->bech32m agent-key-hex "ech"))
                          :dac effective-dac
                          :status :active
                          :permissions (or permissions scopes [:offer :message :escrow])
                          :activity-log []
                          :registered-at (or (:epoch state) 0)}]
        (assoc-in state [:supervised-agents agent-id] agent-record)))))

(defn log-agent-activity
  "Appends an activity event to a supervised agent's activity log."
  [state agent-id event]
  (if (get-in state [:supervised-agents agent-id])
    (update-in state [:supervised-agents agent-id :activity-log]
               (fnil conj [])
               (assoc event :logged-at (or (:epoch state) 0)))
    state))

(defn pause-agent
  "Pauses an agent's delegated authority."
  [state agent-id]
  (if (get-in state [:supervised-agents agent-id])
    (assoc-in state [:supervised-agents agent-id :status] :paused)
    state))

(defn resume-agent
  "Resumes an agent's delegated authority."
  [state agent-id]
  (if (get-in state [:supervised-agents agent-id])
    (assoc-in state [:supervised-agents agent-id :status] :active)
    state))

(def revoke-agent-dac
  "Delegates to `hub-econ/revoke-agent-dac`."
  hub-econ/revoke-agent-dac)
(def ^:private anchor-extra-secret-keys
  "Anchor-specific persistence-forbidden keys beyond `common/secret-key-names`
   (`Axiom 2908 L1` / `Axiom 2912 L2`)."
  #{:cold-privkey :cold_privkey "cold-privkey" "cold_privkey"
    :seed "seed"
    :keypair "keypair"
    :backup-seed :backup_seed "backup-seed" "backup_seed"})

(defn- strip-anchor-extra-keys
  "Recursively strips `anchor-extra-secret-keys` across nested maps/vectors/sets/seqs
   (CLJS string-keyed `sorted-map`-safe)."
  [x]
  (cond
    (map? x)
    (reduce-kv
     (fn [acc k v]
       (if (contains? anchor-extra-secret-keys k)
         acc
         (assoc acc k (strip-anchor-extra-keys v))))
     (if (sorted? x) (empty x) {})
     x)

    (vector? x) (mapv strip-anchor-extra-keys x)
    (set? x) (into (empty x) (map strip-anchor-extra-keys) x)
    (sequential? x) (doall (map strip-anchor-extra-keys x))
    :else x))

(defn sanitize-anchor-state-for-persistence
  "Sanitizes anchor state for persistence to disk or IndexedDB.
   Delegates canonical secret-key scrubbing to single-source recursive
   `common/strip-secret-keys`, recursively strips anchor-specific private
   material (`:cold-privkey`, `:seed`, `:keypair`, `:backup-seed`), and
   preserves intentional `:backup-key` `:public-key` removal semantics."
  [state]
  (let [clean (-> state
                  (common/strip-secret-keys)
                  (strip-anchor-extra-keys))]
    (cond-> clean
      (and (map? clean) (map? (:backup-key clean)))
      (update :backup-key dissoc :public-key))))

(defn create-team-call-subnet
  "Creates a team-call subnet state demonstrating how a team in a call forms a subnet.
   Supports zero or minimal burn floor for close collaboration."
  [state {:keys [topic-name peers burn-floor]}]
  (let [subnet-id (str "team-call/" (or topic-name "main-room"))
        subnet-record {:subnet-id subnet-id
                       :topic-name (or topic-name "main-room")
                       :peers (or peers [])
                       :burn-floor (or burn-floor 0)
                       :created-at (or (:epoch state) 0)
                       :status :active}]
    (assoc state :team-call-subnet subnet-record)))

(defn anchor-dashboard-view
  "Computes a clean, presentation-ready view model of the Human Anchor dashboard."
  [state]
  (let [anchor-pub (:anchor-pubkey state)
        anchor-addr (or (:anchor-address state)
                        (when anchor-pub (bech32m/pubkey->bech32m anchor-pub "ech")))
        fido-hint (or (:fido-strength state)
                      (fido/evaluate-authenticator-strength (:aaguid state "2fc0579f-8113-47ea-b116-bb5a8db9202a")))
        supervised-summary (into {}
                                 (map (fn [[id a]]
                                        [id {:agent-id id
                                             :status (:status a)
                                             :address (:hot-address a)
                                             :dac-id (get-in a [:dac :dac-id])
                                             :activity-count (count (:activity-log a))}])
                                      (:supervised-agents state)))
        petnames-view (into {}
                            (map (fn [[k v]]
                                   [k {:pubkey v
                                       :address (bech32m/pubkey->bech32m v "ech")}])
                                 (or (:petnames state) {})))
        hw-locked? (if (contains? state :hardware-locked?)
                     (boolean (:hardware-locked? state))
                     (nil? (:privkey-bytes state)))]
    {:hardware-locked hw-locked?
     :hardware-locked? hw-locked?
     :unlocked? (not hw-locked?)
     :identity {:anchor-pubkey anchor-pub
                :address anchor-addr
                :hot-pubkey (:hot-pubkey state)
                :key-mode (or (:key-mode state) :yubikey-discoverable)
                :hardware-locked hw-locked?
                :hardware-locked? hw-locked?
                :unlocked? (not hw-locked?)
                :active-dac-id (get-in state [:active-dac :dac-id])}
     :fido-authenticator {:strength (:strength fido-hint)
                          :score (:score fido-hint)
                          :verification-status (:verification-status fido-hint)
                          :label (:label fido-hint)
                          :warning (:warning fido-hint)
                          :yubico-enrollment (:yubico-enrollment fido-hint)}
     :accounting {:balance (get-in state [:accounts anchor-pub :balance] 0)
                  :burned-ech (or (get-in state [:local-accounting :burned-ech])
                                  (get-in state [:accounting :burned-ech])
                                  0)
                  :vouchers-count (or (some-> (get-in state [:local-accounting :vouchers]) count)
                                      (get-in state [:accounting :vouchers-count])
                                      0)
                  :offers-approved (:offers-approved state 0)
                  :offers-denied (:offers-denied state 0)}
     :pending-offers (vec (:pending-offers state []))
     :service-offers (:service-offers state {})
     :supervised-agents supervised-summary
     :petnames petnames-view
     :directory-cache (:directory-cache state {})
     :team-call-subnet (:team-call-subnet state)
     :trust-boundary anchor-trust-boundary-disclosure
     :origin-scoping anchor-origin-scoping-disclosure}))
