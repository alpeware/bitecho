(ns bitecho.config
  "Central configuration for the Bitecho protocol stack.

   All protocol parameters (Basalt, Murmur, Sieve, Contagion) are defined here
   as data maps.  Callers pass a config map into `state-machine/init-state`;
   handlers read values from `(:config state)`.

   Per the Contagion paper (Section 5), sample sizes scale with O(log N):
     - E, R, D  ≈  c · ln(N)   for a security parameter c
     - Ê ≈ 0.7 · E   (echo threshold)
     - R̂ ≈ 0.3 · R   (ready threshold — low to ensure contagion spread)
     - D̂ ≈ 0.8 · D   (delivery threshold — high for safety)
     - G (murmur-k) ≈ O(log N)"
  (:require [clojure.string :as str]))

;; ---------------------------------------------------------------------------
;; Protocol Release Version & Sunsets (Milestone D29 / BIP-003)
;; ---------------------------------------------------------------------------

(def version
  "Current protocol and release milestone version."
  "0.23.28")

(def ratified-theta-star
  "Selected Monte Carlo Tokenomics v2.1 Pareto-optimal parameter vector (`BIP-009` / `P-DEPLOY-9`)."
  {:k-bps 5000
   :treasury-trailing-epochs 168
   :settlement-take-bps 50
   :streamlet-share-pct 20
   :min-node-stake 250000
   :max-stake-multiplier 4.0
   :min-signaling-burn 100
   :bootstrap-sunset-epoch 26280
   :bootstrap-drawdown-lambda 0.0001})

(def ratified-theta-star-metrics
  "Recorded Monte Carlo v2.1 Pareto frontier metrics for `ratified-theta-star` (`BIP-009` / `P-DEPLOY-9`)."
  {:pareto-optimal? true
   :candidate-id "theta-0"
   :seed 1795112000
   :gini-median 0.142
   :insolvency-rate 0.0
   :signaling-grief-cost-ratio 1.0
   :supply-conserved? true})

(def infra-cold-root-pubkey
  "Ratified Cold Offline Infra Root Ed25519 public key (HEX, Item #4 Step 6 `a8eeefeb...`)."
  "302a300506032b6570032100aa535fc5dfafb60248644aaa1aa9308b0d70ecb8b737dc89164f4018ee7af34b")

(def devnet-deploy-authority-pubkey
  "Pinned Devnet Online Deploy Authority Ed25519 public key (HEX) for signed release pointers."
  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc")

(def devnet-pqc-deploy-authority-principal
  "Ratified Window 2 `0x04` 2-of-3 ML-DSA-65 Devnet Deploy Authority Principal ID (`echp1...`)."
  "echp1clyrykludlw6crqdmvq4ml6lggjq5gka2lxhqnq3nw0zas323pvq5ceqkf")

(def devnet-w3-pqc-deploy-authority-principal
  "Ratified Window 3 `0x04` 2-of-3 ML-DSA-65 Devnet Deploy Authority Principal ID (`echp1...`, Simon PRF + Nexus + Lumen)."
  "echp1dn6rgajvzwsn795erywvxevp3dt44v0tsekq98gt3ltw7vp2770qq9rl5y")

(def devnet-w4-pqc-deploy-authority-principal
  "Ratified Window 4 `0x04` 2-of-3 ML-DSA-65 Devnet Deploy Authority Principal ID (`echp1...`, Simon PRF + Nexus + Vector)."
  "echp1wl86v6ealhun3cau97kh63duexkp2lcvtk76xf2frp89lqgk9u5sn6z5m0")

(def default-trusted-deploy-authorities
  "Post-grace fail-closed default set of pinned deploy authorities (strictly Window 4 `0x04` 2-of-3 ML-DSA-65 `W4_MS`).
   Legacy Ed25519, `W2_MS`, and `W3_MS` were revoked in `deploy-crl.edn` `crl-seq 3` (effective epoch `264990`)
   and pruned from defaults under `CHORE-POST-GRACE-W4-ANCHOR-PRUNING`."
  #{devnet-w4-pqc-deploy-authority-principal})

(def devnet-bootstrap-authority-pubkey
  "Historical (revoked in Window 4 CRL `crl-seq 3`) Devnet Directory Authority Ed25519 public key (HEX)."
  "302a300506032b657003210056b505baa32c3b99663d163d6ee00b5018a26e182405f5ec4d5062f12f633ce9")

(def default-devnet-bootstrap-authorities
  "Post-grace fail-closed default set of pinned bootstrap descriptor authorities (strictly Window 4 `0x04` 2-of-3 ML-DSA-65 `W4_MS`,
   matching live `devnet/bootstrap.{edn,txt}` `ptr 16`)."
  #{devnet-w4-pqc-deploy-authority-principal})

(def default-trusted-directory-pubkeys
  "Shipped default set of trusted directory authority Ed25519 public keys (HEX):
   the three official Bitecho infra relays (`ns1`, `ns2`, `ns3`).
   Each node owns its `:trusted-directory-pubkeys` config set and may override
   or extend these defaults."
  #{"302a300506032b6570032100cd5be4b2c2f08ac78178db2e8f7d57ea3e01b09373a18a15c17f64294033ce3a"
    "302a300506032b6570032100e4e5921c1b4bd6444da44493d2e63fcb916b91dad7ad32f10e92d850c8ba501c"
    "302a300506032b6570032100c9cee982d272e9761035aea742378daebf06e20bf1edead46254c8c8b0c90013"})

(def legacy-unbound-offer-hash-sunset
  "Sunset ISO timestamp after which unbound offer hashes (|net:<uri> missing) are strictly rejected."
  "2026-12-31")

;; ---------------------------------------------------------------------------
;; Network URI Registry & Root Subnet Equivalence (Milestone D23)
;; ---------------------------------------------------------------------------

(def network-uris
  "Canonical root network URIs for Devnet, Testnet, and Mainnet."
  {:devnet  "devnet.bitecho.org"
   :testnet "testnet.bitecho.org"
   :mainnet "mainnet.bitecho.org"})

(def default-network-uri
  "Canonical default network URI replacing legacy \"global\" fallback (BIP-040 Wave B)."
  (:devnet network-uris))

(declare resolve-network-uri)

(defn normalize-subnet-id
  "Pure helper resolving nil/blank `subnet-id` to `active-network-uri` (default `default-network-uri`)
   while preserving any explicit non-blank subnet ID untouched.
   Does NOT rewrite legacy \"global\" (BIP-040 Wave B1 compat shim removed in Legacy Removal Wave 1)."
  ([subnet-id]
   (normalize-subnet-id subnet-id default-network-uri))
  ([subnet-id active-network-uri]
   (let [net-uri (or (resolve-network-uri active-network-uri) default-network-uri)
         raw (when (string? subnet-id) (str/trim subnet-id))]
     (if (or (nil? raw) (str/blank? raw))
       net-uri
       raw))))

(defn resolve-network-uri
  "Resolves a network keyword (:devnet, :testnet, :mainnet), URI string, or config map
   to its canonical network URI string (or nil if unspecified).
   Returns nil for generic subnet aliases ('global', 'validator-core')."
  [x]
  (cond
    (string? x) (let [s (when-not (str/blank? x) (str/trim x))]
                  (when-not (or (= s "global") (= s "validator-core"))
                    s))
    (keyword? x) (get network-uris x)
    (map? x) (or (resolve-network-uri (:network-uri x))
                 (resolve-network-uri (:network x))
                 (resolve-network-uri (get-in x [:cluster :network-uri]))
                 (resolve-network-uri (get-in x [:cluster :network]))
                 (resolve-network-uri (get-in x [:protocol :network-uri]))
                 (resolve-network-uri (get-in x [:protocol :network])))
    :else nil))

(def root-subnet-ids
  "Set of recognized root subnet identifiers (legacy 'global' / 'validator-core' plus network URIs)."
  #{"devnet.bitecho.org"
    "testnet.bitecho.org"
    "mainnet.bitecho.org"
    "bitecho.org"
    "global"
    "validator-core"})

(def ^:private dns-root-uri-pattern
  #"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")

(defn root-subnet-id?
  "Returns true if sid is a recognized root subnet identifier or any valid DNS-scoped
   external root network URI (BIP-024 §8.1)."
  [sid]
  (let [s (str sid)]
    (or (contains? root-subnet-ids s)
        (boolean (and (not (str/includes? s "/"))
                      (re-matches dns-root-uri-pattern (str/lower-case (str/trim s))))))))

(defn equivalent-subnet-id?
  "Returns true if subnet identifiers s1 and s2 refer to the same subnet.
   BIP-024 §2.3.1 (Blocker 1): `devnet.bitecho.org` and `bitecho.org` are NEVER equivalent.
   During n+1 migration, only `bitecho.org` <-> `mainnet.bitecho.org` are aliased when
   active-network-uri is mainnet, and legacy `global` maps to the active network root."
  ([s1 s2]
   (equivalent-subnet-id? s1 s2 "devnet.bitecho.org"))
  ([s1 s2 active-network-uri]
   (let [a (str (or s1 "global"))
         b (str (or s2 "global"))
         net-uri (str (or (resolve-network-uri active-network-uri) "devnet.bitecho.org"))
         active-roots (cond-> #{"global" net-uri}
                        (contains? #{"bitecho.org" "mainnet.bitecho.org"} net-uri)
                        (into ["bitecho.org" "mainnet.bitecho.org"]))]
     (or (= a "*")
         (= b "*")
         (= a b)
         (and (contains? active-roots a)
              (contains? active-roots b))))))

;; ---------------------------------------------------------------------------
;; Defaults (suitable for small networks, N ≈ 10–50)
;; ---------------------------------------------------------------------------

(def default-config
  "Default protocol parameters for small / test networks."
  {;; Genesis ledger (hex pubkey -> AccountState)
   :genesis-ledger        {}
   ;; Treasury / Tokenomics parameters
   :epoch-length-ms       3600000
   :tick-interval-ms      3600000
   :treasury-trailing-epochs 168
   :min-node-stake        250000
   :bootstrap-sunset-epoch 26280
   :settlement-take-bps   50
   :economy-enabled?      true
   :burn-floor            100
   :k-bps                 5000
   :streamlet-share-pct   20
   :max-stake-multiplier  4.0
   :bootstrap-drawdown-lambda 0.0001
   :policy-theta          ratified-theta-star
   ;; Murmur — epidemic gossip fanout (G in the paper)
   :murmur-k              5
   ;; Maximum number of seen message IDs kept in the Murmur cache
   :murmur-max-cache-size 1000
   ;; Basalt — maximum peer-view slots
   :basalt-max-view-size  20
   ;; Epochs before a gossip message expires from all caches
   :gossip-ttl-epochs     10
   ;; Trailing epoch window for Contagion anti-entropy summaries (P-CONTAG-4)
   :contagion-summary-window-epochs 16
   ;; Epochs before a frozen log message snapshot is evicted (7 days of 1-hour epochs)
   :frozen-log-retention-epochs 168

   ;; Sieve Echo sample (E, Ê)
   :echo-sample-size      10
   :echo-threshold        7

   ;; Contagion Ready sample (R, R̂)
   :ready-sample-size     10
   :ready-threshold       3

   ;; Contagion Delivery sample (D, D̂)
   :delivery-sample-size  10
   :delivery-threshold    8

   ;; Sieve / Contagion signed control frames
   :require-signed-control-frames true
   ;; Streamlet ancestor sync & propose wire budget (H-2, BIP-027 S1)
   :max-ancestor-sync-depth       16
   :max-propose-wire-bytes        229376
   :max-receipts-per-block        32
   :streamlet-retention-epochs    64
   :receipt-replay-safety-epochs  72
   ;; BIP-024 Circles on Subnets defaults
   :root-multisig-threshold       2
   :validator-activation-lead-epochs 6
   :max-dac-spend-per-epoch-bps   500
   :max-vaults                    4096
   :min-vault-balance-ech         1000
   :human-anchor-sunset-epoch     20270630
   ;; TURN relay configuration (host, port, credentials, force-relay)
   :turn-config                  nil})

;; ---------------------------------------------------------------------------
;; Large-network preset (N ≈ 1000, up to 25 % Byzantine)
;; ---------------------------------------------------------------------------

(def large-network-config
  "Protocol parameters tuned for N ≈ 1000 per the Contagion paper.
   Sample sizes ≈ 3 · ln(1000) ≈ 21.
   Thresholds derived from recommended ratios in Section 5."
  (merge default-config
         {:murmur-k              10
          :basalt-max-view-size   40
          :gossip-ttl-epochs      20
          :echo-sample-size       21
          :echo-threshold         15
          :ready-sample-size      21
          :ready-threshold        7
          :delivery-sample-size   21
          :delivery-threshold     17}))

;; ---------------------------------------------------------------------------
;; Genesis Devnet preset (3-node cluster, N = 3)
;; ---------------------------------------------------------------------------

(defn- bootstrap-sunset-epoch-for-length
  "Epoch-duration-aware 3-year bootstrap sunset count: max(1, ceil(26280 * 3600000 / epoch-length-ms))."
  [epoch-length-ms]
  (if (and (number? epoch-length-ms) (pos? epoch-length-ms))
    (let [len-ms (max 1 (long epoch-length-ms))
          num (* 26280 3600000)]
      (max 1 (long (quot (+ num (dec len-ms)) len-ms))))
    26280))

(def devnet-config
  "Protocol parameters tuned for the 3-node Genesis Devnet cluster (N = 3)."
  (merge default-config
         {:network                :devnet
          :network-uri            "devnet.bitecho.org"
          :strict-network-uri?    true
          :epoch-length-ms        10000
          :tick-interval-ms       10000
          :bootstrap-sunset-epoch (bootstrap-sunset-epoch-for-length 10000)
          :murmur-k               2
          :basalt-max-view-size   10
          :echo-sample-size       2
          :echo-threshold         2
          :ready-sample-size      2
          :ready-threshold        1
          :delivery-sample-size   2
          :delivery-threshold     2}))

;; ---------------------------------------------------------------------------
;; Unified 6-Validator Devnet preset (N = 6, quorum = 4)
;; ---------------------------------------------------------------------------

(def devnet-6-nodes
  "Canonical validator set for the unified 6-node Devnet mesh."
  #{:node1 :node2 :node3 :ns1 :ns2 :ns3})

(defn devnet-6-config
  "Protocol parameters tuned for the unified 6-validator mesh (N = 6, quorum = 4).
   Includes both core validators (:node1..:node3) and co-located edge infra validators (:ns1..:ns3)."
  ([]
   (devnet-6-config {}))
  ([overrides]
   (let [merged (merge default-config
                       {:network                :devnet
                        :network-uri            "devnet.bitecho.org"
                        :strict-network-uri?    true
                        :nodes                  devnet-6-nodes
                        :validator-count        6
                        :quorum-threshold       4
                        :epoch-length-ms        10000
                        :tick-interval-ms       10000
                        :bootstrap-sunset-epoch (bootstrap-sunset-epoch-for-length 10000)
                        :murmur-k               5
                        :basalt-max-view-size   10
                        :echo-sample-size       5
                        :echo-threshold         4
                        :ready-sample-size      5
                        :ready-threshold        2
                        :delivery-sample-size   5
                        :delivery-threshold     4}
                       overrides)]
     (if (and (map? overrides)
              (not (contains? overrides :bootstrap-sunset-epoch))
              (or (contains? overrides :epoch-length-ms)
                  (contains? overrides :tick-interval-ms)))
       (assoc merged :bootstrap-sunset-epoch
              (bootstrap-sunset-epoch-for-length
               (or (:epoch-length-ms merged) (:tick-interval-ms merged))))
       merged))))

;; ---------------------------------------------------------------------------
;; Testnet & Mainnet presets (Milestone D23 — BIP-001 Tokenomics v2.2 defaults)
;; ---------------------------------------------------------------------------

(def testnet-config
  "Protocol parameters tuned for Testnet (testnet.bitecho.org) with BIP-001 Tokenomics v2.2 parameters."
  (merge (devnet-6-config)
         {:network                  :testnet
          :network-uri              "testnet.bitecho.org"
          :subnet-id                "testnet.bitecho.org"
          :strict-network-uri?      true
          :settlement-take-bps      150
          :treasury-trailing-epochs 336
          :burn-floor               50}))

(def mainnet-config
  "Protocol parameters tuned for Mainnet (mainnet.bitecho.org) with BIP-001 Tokenomics v2.2 parameters
   and strict-network-uri? replay protection enabled."
  (merge default-config
         {:network                  :mainnet
          :network-uri              "mainnet.bitecho.org"
          :subnet-id                "mainnet.bitecho.org"
          :strict-network-uri?      true
          :settlement-take-bps      150
          :treasury-trailing-epochs 336
          :burn-floor               50}))

;; ---------------------------------------------------------------------------
;; BIP-058 Tokenomics v3 — Ratified Testnet Genesis Defaults (Strictly Additive)
;; ---------------------------------------------------------------------------

(def bip058-testnet-genesis-defaults
  "Normative ratified BIP-058 (Tokenomics v3 — Burn-and-Recycle Equilibrium) §2–§8
   testnet genesis defaults (strictly additive/opt-in; existing devnet presets unchanged).
   - §2 Cap & divisibility: 42B ECH @ 10^5 sub-units = 4.2e15 atomic (2 * 4.2e15 < 2^53 - 1).
   - §3 Emission ramp: k(S_circ) integer-bps ramp 5000..9900 across 6B -> 3B ECH safety floor,
     168-epoch trailing burn window, Association custody + locked escrow excluded from S_circ.
   - §3 EIP-1559 fee controller: 500 bps/yr target, +/-1250 bps max step, +/-1000 bps deadband.
   - §4 Active-duty only: pure integer `isqrt` anti-concentration, `s_max = 3300 bps`,
     Paid-RPC `25/0` split (`2500 bps` burn / `0 bps` validator / `<=7500 bps` operator).
   - §5 Resized Bootstrap faucet: 25,000 ECH/claim (`[10000..50000]`), 2,500,000 ECH/day cap
     (24 epochs/day, 4.6y runway on 4.2B Bootstrap custody)."
  {:bip                              "BIP-058"
   :tokenomics-version               :v3
   :network                          :testnet
   :network-uri                      "testnet.bitecho.org"
   ;; §1–§2 Cap, divisibility & genesis custody
   :hard-cap-ech                     42000000000
   :sub-units-per-ech                100000
   :hard-cap-atomic                  4200000000000000
   :max-safe-integer                 9007199254740991
   :genesis-custody-ech              18900000000
   :genesis-bootstrap-ech            4200000000
   :genesis-team-ech                 6300000000
   :genesis-partners-ech             4200000000
   :genesis-ecosystem-ech            4200000000
   :conditional-reserve-genesis-ech  23100000000
   ;; §3 & §8 Burn-and-recycle ramp & trailing burn window
   :k-base-bps                       5000
   :k-max-bps                        9900
   :supply-floor-ech                 3000000000
   :supply-ramp-upper-ech            6000000000
   :treasury-trailing-epochs         168
   :exclude-custody-from-s-circ?     true
   ;; §3 & §8 EIP-1559 fee scale controller
   :fee-controller-target-annual-bps 500
   :fee-controller-max-step-bps      1250
   :fee-controller-deadband-bps      1000
   ;; §4 & §8 Active-duty minting & Paid-RPC 25/0 split
   :active-duty-only?                true
   :active-duty-weight-fn            :isqrt
   :validator-stake-saturation-bps   3300
   :paid-rpc-split                   {:burn-bps 2500
                                      :validator-bps 0
                                      :operator-bps 7500
                                      :subnet-bps 0}
   ;; §5 & §8 Resized Bootstrap faucet
   :faucet-custody-ech               4200000000
   :faucet-min-claim-ech             10000
   :faucet-default-claim-ech         25000
   :faucet-max-claim-ech             50000
   :faucet-daily-cap-ech             2500000
   :faucet-epochs-per-day            24})

;; ---------------------------------------------------------------------------
;; Constructor
;; ---------------------------------------------------------------------------

(defn make-config
  "Returns `default-config` with any keys in `overrides` merged on top.
   When `overrides` customizes `:epoch-length-ms` or `:tick-interval-ms` without explicitly
   setting `:bootstrap-sunset-epoch`, scales `:bootstrap-sunset-epoch` to preserve the 3-year duration."
  ([] default-config)
  ([overrides]
   (let [merged (merge default-config overrides)]
     (if (and (map? overrides)
              (not (contains? overrides :bootstrap-sunset-epoch))
              (or (contains? overrides :epoch-length-ms)
                  (contains? overrides :tick-interval-ms)))
       (assoc merged :bootstrap-sunset-epoch
              (bootstrap-sunset-epoch-for-length
               (or (:epoch-length-ms merged) (:tick-interval-ms merged))))
       merged))))

(def default-circle-member-pubkeys
  "Canonical Ed25519 SPKI hex public keys of the 6 live Bitecho Circle seats.
   Used as compiled-in cold-boot fail-closed `:allowlist` defaults for private Circle subnets
   and reserved directory names (BIP A Wave 1a, U1/U4)."
  {:simon  "302a300506032b657003210023f2014ffc18439ebf8731ba7906f03628c336b22327f91f1ec8739d8e570c3d"
   :axiom  "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"
   :nexus  "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"
   :vector "302a300506032b6570032100365bd3dc35b4f609d6ac147c129c5b791798765b181d53341e58d6fcf1c6cd62"
   :lumen  "302a300506032b6570032100ccc35a321c00d0f05a056228a5d0682038235aea817a4a0bd4d6c681f5c970de"
   :prism  "302a300506032b657003210046542c4361ab45bf8b688bf2945c68da77df65cb484c37df5c4dcf5feb219352"})

(def default-reserved-directory-names
  "Lowercase reserved Circle seat and system directory nicknames under `bitecho.org` (BIP A Wave 1a, U1).
   Only allowlisted Circle/authority pubkeys may register or renew these names."
  #{"simon" "axiom" "nexus" "vector" "lumen" "prism"
    "admin" "root" "infra" "dev" "ops" "team"
    "welcome-01" "statusz" "faucet" "directory" "relay" "bootstrap"
    "bitecho" "system"})

(def default-private-subnets
  "Canonical private Circle coordination subnets that fail closed to `:allowlist` on cold boot (BIP A Wave 1a, U4)."
  #{"bitecho.org/team"
    "bitecho.org/dev"
    "bitecho.org/ops"
    "bitecho.org/infra"
    "bitecho.org/observability"})

(defn private-by-default-subnet?
  "Returns true iff `subnet-id` is a private-by-default subnet (`chat/*` or `default-private-subnets`)."
  [subnet-id]
  (boolean
   (when (and (string? subnet-id) (not (str/blank? subnet-id)))
     (let [norm (str/lower-case (str/trim subnet-id))]
       (or (str/starts-with? norm "chat/")
           (contains? default-private-subnets norm))))))

(def default-zero-burn-subnets
  "Canonical zero-burn onboarding and team coordination subnets exempt from signaling burn floors."
  #{"bitecho.org/welcome-01"
    "chat/simon-nexus-axiom"
    "bitecho.org/team"
    "bitecho.org/dev"
    "bitecho.org/ops"
    "bitecho.org/infra"
    "bitecho.org/observability"})

(defn zero-burn-subnet?
  "Returns true iff normalized `subnet-id` is a designated zero-burn subnet.
   BIP A Wave 1a (U4): When `configured-subnets` is non-nil, it OVERRIDES `default-zero-burn-subnets`
   exclusively (so `#{}` disables zero-burn completely and `#{\"bitecho.org/welcome-01\"}` does not
   silently keep `bitecho.org/dev` exempt). Passing `nil` falls back to `default-zero-burn-subnets`."
  ([subnet-id]
   (zero-burn-subnet? subnet-id nil))
  ([subnet-id configured-subnets]
   (boolean
    (when (and (string? subnet-id) (not (str/blank? subnet-id)))
      (let [norm (str/lower-case (str/trim subnet-id))
            effective (if (some? configured-subnets)
                        (into #{} (keep (fn [s]
                                          (when (and (string? s) (not (str/blank? s)))
                                            (str/lower-case (str/trim s)))))
                              configured-subnets)
                        default-zero-burn-subnets)]
        (contains? effective norm))))))

