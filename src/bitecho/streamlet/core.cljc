(ns bitecho.streamlet.core
  "Streamlet core data structures and pure functions.
   Portable across Clojure (JVM) and ClojureScript (Node/Browser)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [bitecho.util.platform :as platform]
            [clojure.set :as set]
            [clojure.string :as str]))

(defrecord ^{:doc "Streamlet consensus block record."} Block [epoch parent-hash payload proposer signature])

#_{:clj-kondo/ignore [:redefined-var]}
(defn ->Block
  "Constructs a Block record.
   Supports 4-arity (signature defaults to nil) and 5-arity."
  ([epoch parent-hash payload proposer]
   (Block. epoch parent-hash payload proposer nil))
  ([epoch parent-hash payload proposer signature]
   (Block. epoch parent-hash payload proposer signature)))

(defrecord ^{:doc "Streamlet vote record."} Vote [block-hash epoch voter-signature])

(def max-epoch-catchup-delta
  "Maximum allowed forward epoch jump from a single message or ancestor step."
  64)

(def ^{:doc "Converts byte array to hex string."} bytes->hex basalt/bytes->hex)

(defn valid-hex-string?
  "Returns true if s is a non-empty, even-length hex string."
  [s]
  (boolean (and (string? s)
                (pos? (count s))
                (even? (count s))
                (re-matches #"[0-9a-fA-F]+" s))))

(defn block-signing-bytes
  "Serializes block contents excluding signature for Ed25519 signing."
  [block]
  (fressian/encode-canonical (fressian/strip-untrusted-crypto-tags [(:epoch block) (:parent-hash block) (:payload block) (:proposer block)])))

(defn sign-block
  "Signs a block with proposer's private key bytes, attaching the hex signature."
  [block private-key]
  (assoc block :signature (:sig (principal/prove private-key [(:epoch block) (:parent-hash block) (:payload block) (:proposer block)]))))

(defn sign-block-hybrid
  "BIP-047 Phase 2C: Signs a Streamlet block with BOTH Ed25519 (`:signature`, N+1 compatible)
   and ML-DSA-65 (`:sig-alg :hybrid-ed25519-mldsa65`, `:mldsa65-sig`, `:mldsa65-pk`,
   `:mldsa65-pk-sig`) using an `IHybridKeyProvider`."
  [block hybrid-provider]
  (let [msg-bytes (block-signing-bytes block)
        hyb-sig (kp/sign-hybrid hybrid-provider msg-bytes)
        hyb-pk (kp/hybrid-public-key hybrid-provider)
        _ (when-not (:ok? hyb-sig)
            (throw (ex-info "Hybrid block signing failed" hyb-sig)))
        ed-raw64 (kp/normalize-pubkey-hex (kp/public-key hybrid-provider))
        dsa-pk-hex (str/lower-case (bytes->hex (:mldsa65-pk hyb-pk)))
        bind-sig-hex (str/lower-case (bytes->hex (kp/sign hybrid-provider
                                                          (pqc/mldsa65-pk-binding-bytes ed-raw64 dsa-pk-hex))))]
    (assoc block
           :signature (str/lower-case (bytes->hex (:ed25519-sig hyb-sig)))
           :sig-alg :hybrid-ed25519-mldsa65
           :mldsa65-sig (str/lower-case (bytes->hex (:mldsa65-sig hyb-sig)))
           :mldsa65-pk dsa-pk-hex
           :mldsa65-pk-sig bind-sig-hex)))

(defn verify-hybrid-signature-fields
  "BIP-047 Phase 2C: Purely verifies optional ML-DSA-65 hybrid fields (`:sig-alg`, `:mldsa65-pk`,
   `:mldsa65-sig`, `:mldsa65-pk-sig`) and optional `:trusted-mldsa65-pubkeys` pinning on any
   Ed25519-verified BFT object (block, vote, or checkpoint attestation).
   - If `:sig-alg` is `nil` or `:ed25519`: returns `true` iff the signer is NOT pinned in `:trusted-mldsa65-pubkeys`.
   - If `:sig-alg` is `:hybrid-ed25519-mldsa65`: requires exact pin match (when pinned), valid
     domain-separated Ed25519 key-binding signature (`pqc/mldsa65-pk-binding-bytes`), and valid
     FIPS 204 ML-DSA-65 signature over `msg-bytes`.
   - Any other `:sig-alg` fails closed (`false`)."
  [entry pk-bytes msg-bytes opts]
  (let [sig-alg (:sig-alg entry)
        norm-ed64 (kp/normalize-pubkey-hex (bytes->hex pk-bytes))
        pinned-dsa (some (fn [[k v]]
                           (when (and norm-ed64
                                      (= norm-ed64 (kp/normalize-pubkey-hex k))
                                      (string? v)
                                      (not (str/blank? v)))
                             (schema/lower-trim v)))
                         (:trusted-mldsa65-pubkeys opts))]
    (cond
      (or (nil? sig-alg) (= :ed25519 sig-alg))
      (nil? pinned-dsa)

      (= :hybrid-ed25519-mldsa65 sig-alg)
      (let [dsa-pk-hex (when (string? (:mldsa65-pk entry))
                         (schema/lower-trim (:mldsa65-pk entry)))
            dsa-sig-hex (:mldsa65-sig entry)
            pk-sig-hex (:mldsa65-pk-sig entry)
            pin-ok? (or (nil? pinned-dsa) (= pinned-dsa dsa-pk-hex))
            bind-ok? (and pin-ok?
                          (string? norm-ed64)
                          (string? dsa-pk-hex)
                          (= (* 2 pqc/mldsa65-pk-bytes) (count dsa-pk-hex))
                          (string? pk-sig-hex)
                          (= 128 (count pk-sig-hex))
                          (valid-hex-string? pk-sig-hex)
                          (platform/safe-try #(boolean (:ok? (principal/verify pk-bytes
                                                                               (pqc/mldsa65-pk-binding-bytes norm-ed64 dsa-pk-hex)
                                                                               (basalt/hex->bytes pk-sig-hex)))) false))
            dsa-pk-b (when bind-ok?
                       (platform/safe-try #(basalt/hex->bytes dsa-pk-hex)))
            dsa-sig-b (when (and bind-ok?
                                 (string? dsa-sig-hex)
                                 (= (* 2 pqc/mldsa65-sig-bytes) (count dsa-sig-hex))
                                 (valid-hex-string? dsa-sig-hex))
                        (platform/safe-try #(basalt/hex->bytes dsa-sig-hex)))
            res (when (and dsa-pk-b dsa-sig-b)
                  (pqc/mldsa65-verify (pqc/default-mldsa65-provider)
                                      dsa-pk-b
                                      msg-bytes
                                      dsa-sig-b))]
        (boolean (:ok? res)))

      :else false)))

(defn- lookup-validator-kdesc
  [validator-id opts]
  (when (and (string? validator-id) (map? (:validator-keys opts)))
    (let [vk (:validator-keys opts)
          low (schema/lower-trim validator-id)
          spki-prefix principal/ed25519-spki-prefix-hex
          alt (cond
                (and (= 88 (count low)) (str/starts-with? low spki-prefix)) (subs low 24)
                (= 64 (count low)) (str spki-prefix low)
                :else nil)]
      (or (get vk validator-id)
          (get vk low)
          (when alt (get vk alt))))))

(defn verify-validator-principal-proof
  "Purely verifies an ML-DSA-65 `:principal-proof` attached to a Streamlet block or vote
   against the epoch `:validator-keys` descriptor `kdesc` under context `:vote`.
   Supports both compact validator proofs (omitting redundant 1,952 B `:signer-pk`, resolved from
   `(:pk-bytes kdesc)`) and full proofs (carrying `:signer-pk`, verified for exact equality with
   `(:pk-bytes kdesc)`), as well as both v1 `echp1...` and rolling-upgrade v0 Ed25519 validator IDs."
  [validator-id kdesc msg-bytes proof opts]
  (boolean
   (when (and (map? kdesc)
              (= :mldsa65 (:alg kdesc))
              (fressian/bytes? (:pk-bytes kdesc))
              (map? proof)
              (= :mldsa65 (:signer-alg proof)))
     (let [pk-bytes (:pk-bytes kdesc)
           supplied-pk (:signer-pk proof)
           pk-match? (if (some? supplied-pk)
                       (and (fressian/bytes? supplied-pk)
                            (= (bytes->hex pk-bytes) (bytes->hex supplied-pk)))
                       true)
           eff-proof (if (some? supplied-pk)
                       proof
                       (assoc proof :signer-pk pk-bytes))
           derived (principal/derive-principal-id :mldsa65 pk-bytes)
           expected-pid (when (:ok? derived) (:principal-id derived))
           pinned-pid (:principal-id kdesc)
           vid-low (when (string? validator-id) (schema/lower-trim validator-id))
           dsa-prov (or (:dsa-provider opts) (pqc/default-mldsa65-provider))]
       (and pk-match?
            expected-pid
            (or (nil? pinned-pid) (= (str/lower-case (str pinned-pid)) expected-pid))
            (or (nil? vid-low)
                (not (str/starts-with? vid-low "echp1"))
                (= vid-low expected-pid))
            (true? (:ok? (principal/verify-principal-proof
                          expected-pid msg-bytes eff-proof dsa-prov
                          {:context :vote :allow-v0? false}))))))))

(defn verify-block-signature
  "Verifies the Ed25519 (and optional BIP-047 Phase 2C ML-DSA-65 hybrid OR Step 2b ML-DSA-65
   `:principal-proof`) signature of a block against the proposer's public key bytes and optional
   `{:trusted-mldsa65-pubkeys ... :validator-keys ... :require-pqc-validator-qc? ...}`.
   - Rolling-upgrade mode (`:require-pqc-validator-qc?` false/nil): if `:principal-proof` is present
     and a `:validator-keys` entry exists for `:proposer`, verifies `:principal-proof` fail-closed;
     otherwise accepts classical Ed25519.
   - Strict mode (`:require-pqc-validator-qc? true`): requires valid ML-DSA-65 `:principal-proof`
     bound to `:validator-keys` (rejects classical-only blocks fail-closed)."
  ([block proposer-pubkey-bytes]
   (verify-block-signature block proposer-pubkey-bytes nil))
  ([block proposer-pubkey-bytes opts]
   (boolean
    (when (and (map? block)
               (valid-hex-string? (:signature block))
               (fressian/bytes? proposer-pubkey-bytes))
      (platform/safe-try #(let [proposer-id (:proposer block)
                                msg-bytes (block-signing-bytes block)
                                kdesc (lookup-validator-kdesc proposer-id opts)
                                proof (:principal-proof block)
                                strict-pqc? (boolean (:require-pqc-validator-qc? opts))
                                pqc-ok? (cond
                                          strict-pqc?
                                          (verify-validator-principal-proof proposer-id kdesc msg-bytes proof opts)

                                          (and kdesc (some? proof))
                                          (verify-validator-principal-proof proposer-id kdesc msg-bytes proof opts)

                                          :else true)]
                            (and pqc-ok?
                                 (:ok? (principal/verify proposer-pubkey-bytes
                                                         [(:epoch block) (:parent-hash block) (:payload block) (:proposer block)]
                                                         (basalt/hex->bytes (:signature block))))
                                 (verify-hybrid-signature-fields block proposer-pubkey-bytes msg-bytes opts))) false)))))

(defn verify-vote-signature
  "Verifies the Ed25519 (and optional BIP-047 Phase 2C ML-DSA-65 hybrid OR Step 2b ML-DSA-65
   `:principal-proof`) OR Wave 1 v1 `echp1...` ML-DSA-65 epoch `:validator-keys` signature of a vote.
   Supports N/N-1 rolling verification and optional `{:trusted-mldsa65-pubkeys ... :validator-keys ...
   :require-pqc-validator-qc? ...}`.
   Returns false on any non-string field, malformed hex, or verification error."
  ([vote voter-pubkey-bytes]
   (verify-vote-signature vote voter-pubkey-bytes nil))
  ([vote voter-pubkey-bytes opts]
   (boolean
    (when (and (map? vote)
               (string? (:block-hash vote))
               (valid-hex-string? (:voter-signature vote)))
      (let [v-id (:voter vote)
            compact-kdesc (cond
                            (and (map? voter-pubkey-bytes) (:alg voter-pubkey-bytes) (:pk-bytes voter-pubkey-bytes))
                            voter-pubkey-bytes

                            (and (string? v-id)
                                 (str/starts-with? (str/lower-case v-id) "echp1")
                                 (:ok? (bech32m/bech32m->principal (str/lower-case v-id)))
                                 (map? (:validator-keys opts)))
                            (lookup-validator-kdesc v-id opts)

                            :else nil)]
        (if compact-kdesc
          (platform/safe-try #(let [sig-bytes (basalt/hex->bytes (:voter-signature vote))
                                    msg-bytes (fressian/utf8->bytes (:block-hash vote))
                                    dsa-prov (or (:dsa-provider opts) (pqc/default-mldsa65-provider))
                                    derived (principal/derive-principal-id :mldsa65 (:pk-bytes compact-kdesc))
                                    ctx-res (principal/wrap-context-bytes :vote msg-bytes)]
                                (and (= :mldsa65 (:alg compact-kdesc))
                                     (:ok? derived)
                                     (:ok? ctx-res)
                                     (or (nil? v-id) (= (:principal-id derived) (str/lower-case (str v-id))))
                                     (true? (:ok? (pqc/mldsa65-verify dsa-prov (:pk-bytes compact-kdesc) (:bytes ctx-res) sig-bytes))))) false)
          (let [pk-bytes (if (string? voter-pubkey-bytes)
                           (basalt/hex->bytes voter-pubkey-bytes)
                           voter-pubkey-bytes)
                pk-hex-lookup (or v-id (when (fressian/bytes? pk-bytes) (str/lower-case (bytes->hex pk-bytes))))
                kdesc (lookup-validator-kdesc pk-hex-lookup opts)
                proof (:principal-proof vote)
                strict-pqc? (boolean (:require-pqc-validator-qc? opts))]
            (when (fressian/bytes? pk-bytes)
              (platform/safe-try #(let [sig-bytes (basalt/hex->bytes (:voter-signature vote))
                                        msg-bytes (fressian/utf8->bytes (:block-hash vote))
                                        pqc-ok? (cond
                                                  strict-pqc?
                                                  (verify-validator-principal-proof pk-hex-lookup kdesc msg-bytes proof opts)

                                                  (and kdesc (some? proof))
                                                  (verify-validator-principal-proof pk-hex-lookup kdesc msg-bytes proof opts)

                                                  :else true)
                                        ed-ok? (or (:ok? (principal/verify pk-bytes msg-bytes sig-bytes))
                                                   (:ok? (principal/verify pk-bytes (fressian/encode-canonical (:block-hash vote)) sig-bytes)))]
                                    (and pqc-ok?
                                         ed-ok?
                                         (verify-hybrid-signature-fields vote pk-bytes msg-bytes opts))) false)))))))))

(defn hash-block
  "Serializes a block to canonical bytes, hashes via SHA-256, and returns a hex string."
  [block]
  (bytes->hex (crypto/sha256 (fressian/encode-canonical (into {} block)))))

(defn- attach-mldsa65-principal-proof
  "Attaches an ML-DSA-65 `:principal-proof` (under `:context :vote`) and `:principal-id`
   when `state` carries an unlocked `:mldsa65-keypair`, preserving classical fields for
   zero-stall rolling upgrades."
  [entry state msg-bytes]
  (let [dsa-kp (:mldsa65-keypair state)]
    (if (and (map? dsa-kp)
             (fressian/bytes? (:public-key dsa-kp))
             (fressian/bytes? (:private-key dsa-kp)))
      (let [pres (principal/sign-principal-proof
                  {:signer-alg :mldsa65
                   :signer-pk (:public-key dsa-kp)
                   :signer-sk (:private-key dsa-kp)
                   :context :vote}
                  msg-bytes)]
        (if (:ok? pres)
          (cond-> (assoc entry :principal-proof (dissoc (:proof pres) :signer-pk))
            (:principal-id dsa-kp) (assoc :principal-id (:principal-id dsa-kp)))
          entry))
      entry)))

(defn propose-block
  "Proposes a block for a given epoch.
   Uses :node-pubkey for the proposer, :head-hash (defaulting to 'genesis') for parent-hash,
   and :mempool (defaulting to []) for payload.
   Signs the block if a private key is present in state, and attaches an ML-DSA-65 `:principal-proof`
   when `:mldsa65-keypair` is unlocked in state."
  [state epoch]
  (let [raw-block (->Block epoch
                           (get state :head-hash "genesis")
                           (get state :mempool [])
                           (get state :node-pubkey))
        priv-key (or (get-in state [:keypair :private])
                     (get-in state [:keys :private])
                     (:node-private-key state))
        signed (if priv-key
                 (sign-block raw-block priv-key)
                 raw-block)]
    (attach-mldsa65-principal-proof signed state (block-signing-bytes signed))))

(defn chain-length
  "Calculates the length of the chain ending at block-hash.
   Guards against cycles using a visited set: returns -1 if a cycle is detected,
   indicating an invalid cyclic chain.
   Returns -1 if chain terminates at an unknown/unrooted parent (orphan fragment).
   Optional 3-arity accepts block-depths map for O(1) cached lookups."
  ([blocks block-hash]
   (chain-length blocks block-hash nil))
  ([blocks block-hash block-depths]
   (loop [curr block-hash
          visited #{}
          len 0]
     (cond
       (= curr "genesis") len
       (contains? visited curr) -1
       (and (map? block-depths) (contains? block-depths curr))
       (let [d (long (get block-depths curr -1))]
         (if (>= d 0) (+ d len) -1))
       :else (if-let [block (get blocks curr)]
               (recur (:parent-hash block) (conj visited curr) (inc len))
               -1)))))

(defn- lookup-known-depth
  "Looks up a positive topological depth for `h`, consulting cached `:block-depths`
   first and immutable `:executed-root-depths` second. Returns nil if unknown."
  [depths exec-root-depths h]
  (let [d1 (long (get depths h 0))
        d2 (long (get exec-root-depths h 0))]
    (cond
      (pos? d1) d1
      (pos? d2) d2
      :else nil)))

(def default-max-executed-root-depths
  "BIP-025 §4.1: Strict O(1) cap on `:executed-root-depths` entries retained in snapshots."
  512)

(defn prune-executed-root-depths
  "BIP-025 §4.1: Prunes `:executed-root-depths` to retain all `protected-hashes`
   (`protected-anchors ∪ pruned-exec-blocks ∪ keys(:blocks) ∪ referenced-parents`)
   plus highest-depth entries up to `max-entries` (default 512), keeping `lookup-known-depth`
   100% exact for all active blocks while preventing unbounded snapshot growth."
  ([state protected-hashes]
   (prune-executed-root-depths state protected-hashes default-max-executed-root-depths))
  ([state protected-hashes max-entries]
   (let [existing (or (:executed-root-depths state) {})
         cap (max 1 (long (or max-entries default-max-executed-root-depths)))]
     (if (<= (count existing) cap)
       state
       (let [prot-set (set (or protected-hashes #{}))
             kept-protected (select-keys existing prot-set)
             rem-slots (max 0 (- cap (count kept-protected)))
             extras (if (pos? rem-slots)
                      (->> existing
                           (remove (fn [[h _]] (contains? prot-set h)))
                           (sort-by (fn [[h d]] [(- (schema/long0 d)) (str h)]))
                           (take rem-slots))
                      [])
             pruned (into kept-protected extras)]
         (assoc state :executed-root-depths pruned))))))

(defn record-executed-root-depths
  "Immutably records true positive topological depths of `hashes` into `:executed-root-depths`.
   Never overwrites an existing positive entry in `:executed-root-depths`."
  [state hashes]
  (let [depths (or (:block-depths state) {})
        existing (or (:executed-root-depths state) {})
        updated (reduce (fn [acc h]
                          (if (pos? (long (get acc h 0)))
                            acc
                            (let [d (long (get depths h 0))]
                              (if (pos? d)
                                (assoc acc h d)
                                acc))))
                        existing
                        hashes)]
    (if (identical? updated existing)
      state
      (assoc state :executed-root-depths updated))))

(defn record-block-depth
  "Records the chain depth of block-hash in (:block-depths state) if it roots to genesis or an executed root.
   Always consults `:block-depths` then immutable `:executed-root-depths` before any fallback.
   NEVER seeds depth from `:epoch` or `:last-executed-finalized-epoch`.
   Does not cache depths for unrooted orphan chains or cyclic chains."
  [state block-hash]
  (let [blocks (:blocks state)
        depths (get state :block-depths {})
        exec-root-depths (get state :executed-root-depths {})
        executed-roots (or (:executed-finalized-blocks state) #{})]
    (cond
      (or (nil? block-hash) (= block-hash "genesis") (contains? depths block-hash))
      state

      :else
      (if-let [block (get blocks block-hash)]
        (let [p-hash (:parent-hash block)]
          (cond
            (= p-hash "genesis")
            (assoc-in state [:block-depths block-hash] 1)

            (lookup-known-depth depths exec-root-depths p-hash)
            (let [d (lookup-known-depth depths exec-root-depths p-hash)]
              (-> state
                  (assoc-in [:block-depths p-hash] d)
                  (assoc-in [:block-depths block-hash] (inc d))))

            (and (contains? executed-roots p-hash) (not (contains? blocks p-hash)))
            (-> state
                (assoc-in [:block-depths p-hash] 1)
                (assoc-in [:block-depths block-hash] 2))

            :else
            (loop [curr p-hash
                   path [block-hash]
                   visited #{block-hash}]
              (cond
                (= curr "genesis")
                (let [path-rev (vec (rseq path))
                      new-depths (into {} (map-indexed (fn [idx h] [h (inc idx)]) path-rev))]
                  (update state :block-depths (fnil merge {}) new-depths))

                (contains? visited curr)
                state

                (lookup-known-depth depths exec-root-depths curr)
                (let [d (lookup-known-depth depths exec-root-depths curr)
                      path-rev (vec (rseq path))
                      new-depths (into {curr d} (map-indexed (fn [idx h] [h (+ d (inc idx))]) path-rev))]
                  (update state :block-depths (fnil merge {}) new-depths))

                (and (contains? executed-roots curr) (not (contains? blocks curr)))
                (let [path-rev (vec (rseq path))
                      new-depths (into {curr 1} (map-indexed (fn [idx h] [h (+ 1 (inc idx))]) path-rev))]
                  (update state :block-depths (fnil merge {}) new-depths))

                :else
                (if-let [curr-blk (get blocks curr)]
                  (recur (:parent-hash curr-blk) (conj path curr) (conj visited curr))
                  state)))))
        state))))

(defn repair-corrupt-block-depths
  "Self-heals any mathematically impossible cached `:block-depths` entries where
   `depth > (:epoch block)` OR where a cached `:block-depths` entry contradicts
   the immutable `:executed-root-depths` truth. Strips poisoned entries, restores
   `:executed-root-depths` truth, recomputes affected blocks in ascending `:epoch` order,
   and records a counted Rule 5 `:corrupt-block-depth-repaired` diagnostic counter & event."
  [state]
  (let [blocks (:blocks state)
        depths (:block-depths state)
        exec-root-depths (or (:executed-root-depths state) {})
        corrupt-roots (when (and (map? depths) (map? exec-root-depths))
                        (into []
                              (keep (fn [[h d]]
                                      (let [true-d (get exec-root-depths h)]
                                        (when (and (some? true-d)
                                                   (pos? (long true-d))
                                                   (not= (schema/long0 d) (long true-d)))
                                          [h (long true-d)]))))
                              depths))
        corrupt-blocks (when (and (map? blocks) (map? depths))
                         (into []
                               (keep (fn [[h d]]
                                       (when-let [blk (get blocks h)]
                                         (let [ep (schema/long0 (:epoch blk))]
                                           (when (and (pos? ep) (> (schema/long0 d) ep))
                                             [ep h])))))
                               depths))]
    (if (and (empty? corrupt-roots) (empty? corrupt-blocks))
      state
      (let [root-hashes (mapv first corrupt-roots)
            sorted-block-hashes (mapv second (sort-by first corrupt-blocks))
            all-repaired-hashes (vec (distinct (concat root-hashes sorted-block-hashes)))
            repaired-count (count all-repaired-hashes)
            diag-ev {:fx/type :fx/diagnose
                     :reason :corrupt-block-depth-repaired
                     :count repaired-count
                     :hashes all-repaired-hashes}
            cleaned-blocks (update state :block-depths #(apply dissoc % sorted-block-hashes))
            restored-roots (reduce (fn [st [h true-d]]
                                     (assoc-in st [:block-depths h] true-d))
                                   cleaned-blocks
                                   corrupt-roots)
            rebuilt (reduce record-block-depth restored-roots sorted-block-hashes)]
        (-> rebuilt
            (update-in [:diagnostics :corrupt-block-depth-repaired] (fnil + 0) repaired-count)
            (update-in [:diagnostics :corrupt-block-depth-repaired-events]
                       (fn [evs]
                         (let [v (conj (vec (or evs [])) diag-ev)]
                           (if (> (count v) 64)
                             (subvec v (- (count v) 64))
                             v)))))))))

(defn longest-notarized-parent?
  "Returns true if parent-hash extends one of the longest notarized chains in state.
   If no blocks are notarized yet, only 'genesis' is valid.
   If notarized blocks exist, parent-hash must be a notarized block with maximal chain length.
   When child-epoch is provided, requires child-epoch > parent-epoch when parent-hash is not 'genesis'.
   Returns false if parent-hash or any notarized ancestor is cyclic."
  ([state parent-hash]
   (longest-notarized-parent? state parent-hash nil))
  ([state parent-hash child-epoch]
   (let [notarized (get state :notarized-blocks #{})
         blocks (get state :blocks {})
         depths (:block-depths state)]
     (if (empty? notarized)
       (= parent-hash "genesis")
       (let [parent-len (chain-length blocks parent-hash depths)
             valid-lens (filterv pos? (map #(chain-length blocks % depths) notarized))
             epoch-monotonic? (or (nil? child-epoch)
                                  (= parent-hash "genesis")
                                  (> (long child-epoch) (long (get-in blocks [parent-hash :epoch] 0))))]
         (boolean
          (and (pos? parent-len)
               (contains? notarized parent-hash)
               epoch-monotonic?
               (seq valid-lens)
               (= parent-len (reduce max 0 valid-lens)))))))))

(defn cast-vote
  "Casts a vote on a block if the state has not already voted in this epoch
   and the block's parent-hash extends one of the longest notarized chains.
   Returns a Vote record with a valid signature (plus ML-DSA-65 `:principal-proof` when
   `:mldsa65-keypair` is unlocked in state), or nil if already voted or invalid parent."
  [state block]
  (let [epoch (:epoch block)
        parent-hash (:parent-hash block)
        voted (get state :voted-epochs #{})]
    (when (and (not (contains? voted epoch))
               (longest-notarized-parent? state parent-hash epoch))
      (let [b-hash (hash-block block)
            msg-bytes (fressian/utf8->bytes b-hash)
            private-key (get-in state [:keypair :private])
            sig-hex (:sig (principal/prove private-key msg-bytes))
            base-vote (->Vote b-hash epoch sig-hex)]
        (attach-mldsa65-principal-proof base-vote state msg-bytes)))))

(defn cast-vote-hybrid
  "BIP-047 Phase 2C: Casts a hybrid Ed25519 + ML-DSA-65 Streamlet vote using an `IHybridKeyProvider`,
   preserving N+1 `:voter-signature` while attaching `:sig-alg :hybrid-ed25519-mldsa65`,
   `:mldsa65-sig`, `:mldsa65-pk`, and `:mldsa65-pk-sig`."
  [state block hybrid-provider]
  (let [epoch (:epoch block)
        parent-hash (:parent-hash block)
        voted (get state :voted-epochs #{})]
    (when (and (not (contains? voted epoch))
               (longest-notarized-parent? state parent-hash epoch))
      (let [b-hash (hash-block block)
            msg-bytes (fressian/utf8->bytes b-hash)
            hyb-sig (kp/sign-hybrid hybrid-provider msg-bytes)
            hyb-pk (kp/hybrid-public-key hybrid-provider)
            _ (when-not (:ok? hyb-sig)
                (throw (ex-info "Hybrid vote signing failed" hyb-sig)))
            ed-raw64 (kp/normalize-pubkey-hex (kp/public-key hybrid-provider))
            dsa-pk-hex (str/lower-case (bytes->hex (:mldsa65-pk hyb-pk)))
            bind-sig-hex (str/lower-case (bytes->hex (kp/sign hybrid-provider
                                                              (pqc/mldsa65-pk-binding-bytes ed-raw64 dsa-pk-hex))))]
        (assoc (->Vote b-hash epoch (str/lower-case (bytes->hex (:ed25519-sig hyb-sig))))
               :sig-alg :hybrid-ed25519-mldsa65
               :mldsa65-sig (str/lower-case (bytes->hex (:mldsa65-sig hyb-sig)))
               :mldsa65-pk dsa-pk-hex
               :mldsa65-pk-sig bind-sig-hex)))))

(defn quorum-threshold
  "Calculates the 2n/3 quorum threshold for a network of size n."
  [n]
  (int (platform/ceil (/ (* 2.0 n) 3))))

(defn- state-pqc-opts
  "Extracts optional BIP-047 Phase 2C PQC pinning, Wave 1 epoch `:validator-keys`,
   and Step 2b `:require-pqc-validator-qc?` from Streamlet state."
  [state]
  (let [opts (cond-> {}
               (:trusted-mldsa65-pubkeys state)
               (assoc :trusted-mldsa65-pubkeys (:trusted-mldsa65-pubkeys state))
               (:validator-keys state)
               (assoc :validator-keys (:validator-keys state))
               (or (:require-pqc-validator-qc? state)
                   (get-in state [:config :require-pqc-validator-qc?]))
               (assoc :require-pqc-validator-qc? true))]
    (when (seq opts) opts)))

(defn accumulate-vote
  "Validates a vote and accumulates it into the block's vote set.
   Rejects Byzantine vote equivocations where a validator votes for two distinct blocks in the same epoch.
   If the accumulated valid votes reach the 2n/3 threshold, adds the block to the :notarized-blocks set."
  [state vote voter-pubkey-bytes n]
  (let [b-hash (when (map? vote) (:block-hash vote))]
    (if (and b-hash (verify-vote-signature vote voter-pubkey-bytes (state-pqc-opts state)))
      (let [pubkey-hex (if (map? voter-pubkey-bytes)
                         (or (when (string? (:voter vote)) (schema/lower-trim (:voter vote)))
                             (bytes->hex (:pk-bytes voter-pubkey-bytes)))
                         (bytes->hex voter-pubkey-bytes))
            v-epoch (or (:epoch vote) (get-in state [:blocks b-hash :epoch]))
            prev-b-hash (when v-epoch (get-in state [:epoch-voters v-epoch pubkey-hex]))]
        (if (and prev-b-hash (not= prev-b-hash b-hash))
          ;; JEP-01: Reject Byzantine vote equivocation fail-closed
          (-> state
              (fx/record-diag :vote-equivocations)
              (update :equivocated-voters (fnil conj #{}) pubkey-hex))
          (let [current-votes (get-in state [:block-votes b-hash] #{})
                new-votes (conj current-votes pubkey-hex)
                state-with-voter (if v-epoch
                                   (assoc-in state [:epoch-voters v-epoch pubkey-hex] b-hash)
                                   state)
                state-with-vote (-> state-with-voter
                                    (assoc-in [:block-votes b-hash] new-votes)
                                    (assoc-in [:block-vote-proofs b-hash pubkey-hex] vote))]
            (if (>= (count new-votes) (quorum-threshold n))
              (update state-with-vote :notarized-blocks (fnil conj #{}) b-hash)
              state-with-vote))))
      state)))

(defn get-ancestors
  "Recursively retrieves the sequence of ancestors for a given block hash.
   Guards against cycles using a visited set: terminates traversal if a cycle is detected.
   Optional 3-arity terminates walk early if parent-hash is in existing-finalized or not in blocks."
  ([blocks block-hash]
   (get-ancestors blocks block-hash nil))
  ([blocks block-hash existing-finalized]
   (loop [curr-hash block-hash
          visited #{block-hash}
          acc []]
     (let [block (get blocks curr-hash)
           parent-hash (:parent-hash block)]
       (if (if existing-finalized
             (or (nil? block)
                 (= "genesis" parent-hash)
                 (not (contains? blocks parent-hash))
                 (contains? existing-finalized parent-hash)
                 (contains? visited parent-hash))
             (or (nil? block)
                 (= "genesis" parent-hash)
                 (contains? visited parent-hash)))
         acc
         (recur parent-hash (conj visited parent-hash) (conj acc parent-hash)))))))

(defn find-consecutive-epoch-head
  "Finds the middle block's hash of any 3 consecutive notarized blocks.
   Returns a sequence of such hashes.
   When existing-finalized is provided, skips candidate if parent-hash is already finalized."
  ([notarized-blocks blocks]
   (find-consecutive-epoch-head notarized-blocks blocks nil))
  ([notarized-blocks blocks existing-finalized]
   (let [notarized-block-maps (keep #(when-let [b (get blocks %)] (assoc b :hash %)) notarized-blocks)
         consecutive-heads
         (keep (fn [{:keys [epoch parent-hash]}]
                 (when-not (and existing-finalized (contains? existing-finalized parent-hash))
                   (let [parent-block (get blocks parent-hash)
                         parent-epoch (:epoch parent-block)]
                     (when (and parent-block
                                (contains? notarized-blocks parent-hash)
                                (= epoch (inc parent-epoch)))
                       (let [grandparent-hash (:parent-hash parent-block)
                             grandparent-block (get blocks grandparent-hash)
                             grandparent-epoch (:epoch grandparent-block)]
                         (when (and grandparent-block
                                    (contains? notarized-blocks grandparent-hash)
                                    (= parent-epoch (inc grandparent-epoch)))
                           parent-hash))))))
               notarized-block-maps)]
     consecutive-heads)))

(defn finalize-prefix
  "Scans the notarized chain. If three adjacent blocks have consecutive epoch numbers,
   finalizes the prefix of blocks starting from the middle block.
   Terminates ancestor walks incrementally at existing finalized blocks.
   Updates :latest-finalized-block-hash to the finalized block hash with highest epoch."
  [state]
  (let [blocks (get state :blocks {})
        notarized-blocks (get state :notarized-blocks #{})
        existing-finalized (get state :finalized-blocks #{})
        heads (find-consecutive-epoch-head notarized-blocks blocks existing-finalized)
        new-finalized (reduce (fn [acc head-hash]
                                (if (contains? existing-finalized head-hash)
                                  acc
                                  (let [ancestors (get-ancestors blocks head-hash existing-finalized)]
                                    (into (conj acc head-hash) ancestors))))
                              #{}
                              heads)]
    (if (empty? new-finalized)
      state
      (let [updated-finalized (into existing-finalized new-finalized)
            candidates (if-let [curr (:latest-finalized-block-hash state)]
                         (conj new-finalized curr)
                         new-finalized)
            new-latest (last (sort-by #(get-in blocks [% :epoch] -1) candidates))
            st-with-depths (reduce record-block-depth state new-finalized)]
        (-> st-with-depths
            (record-executed-root-depths new-finalized)
            (assoc :finalized-blocks updated-finalized
                   :latest-finalized-block-hash new-latest))))))

(def default-streamlet-retention-epochs
  "Default number of historical epochs to retain in :blocks before pruning state (BIP-027 S1.4).
   Verified against catchup horizons: equals `max-epoch-catchup-delta` (64) and is 4x
   `default-max-ancestor-sync-depth` (16); `protected-ancestor-chain-hashes` independently
   retains unexecuted canonical ancestors across longer stalls."
  64)

(def default-max-ancestor-sync-depth
  "Default maximum number of notarized ancestors bundled in a :send-propose command."
  16)

(def default-max-propose-wire-bytes
  "Default maximum encoded wire byte budget (224 KiB) for a :send-propose command,
   preserving 32 KiB headroom under the 256 KiB SCTP max-message-size ceiling while
   fitting >= 12 compact ML-DSA-65 notarized ancestors."
  229376)

(defn protected-ancestor-chain-hashes
  "When state tracks :executed-finalized-blocks or :last-executed-finalized-epoch,
   returns the set of block hashes along the ancestor chain from :head-hash,
   :latest-finalized-block-hash, and any unexecuted :finalized-blocks back to
   (and including) the root anchor in :executed-finalized-blocks.
   Ensures unexecuted canonical ancestors are never orphaned by pruning during long stalls."
  [state]
  (if-not (or (contains? state :executed-finalized-blocks)
              (contains? state :last-executed-finalized-epoch))
    #{}
    (let [blocks (or (:blocks state) {})
          executed (or (:executed-finalized-blocks state) #{})
          finalized (or (:finalized-blocks state) #{})
          unexecuted-fin (set/difference finalized executed)
          roots (into (cond-> #{}
                        (:head-hash state) (conj (:head-hash state))
                        (:latest-finalized-block-hash state) (conj (:latest-finalized-block-hash state)))
                      unexecuted-fin)]
      (reduce (fn [protected start-hash]
                (loop [curr start-hash
                       visited #{}
                       acc protected]
                  (cond
                    (or (nil? curr)
                        (= curr "genesis")
                        (= curr "0000000000000000000000000000000000000000000000000000000000000000")
                        (contains? visited curr))
                    acc

                    (contains? executed curr)
                    (conj acc curr)

                    (contains? acc curr)
                    acc

                    :else
                    (if-let [b (get blocks curr)]
                      (recur (:parent-hash b)
                             (conj visited curr)
                             (conj acc curr))
                      acc))))
              #{}
              roots))))

(defn finalized-epoch
  "Returns the highest finalized epoch known to Streamlet state (from :last-executed-finalized-epoch,
   :finalized-epoch, and the epoch of :latest-finalized-block-hash in :blocks), or 0."
  [state]
  (let [exec-ep (schema/long0 (:last-executed-finalized-epoch state))
        fin-ep (schema/long0 (:finalized-epoch state))
        lfb-hash (:latest-finalized-block-hash state)
        lfb-ep (long (or (when lfb-hash (get-in state [:blocks lfb-hash :epoch])) 0))]
    (max exec-ep fin-ep lfb-ep)))

(defn prune-future-votes
  "Drops all buffered :future-votes entries whose vote epoch is <= finalized-epoch,
   and removes empty block-hash buckets (BIP-027 S1.2)."
  [state]
  (let [fv (:future-votes state)]
    (if (or (not (map? fv)) (empty? fv))
      state
      (let [fin-ep (finalized-epoch state)]
        (if (<= fin-ep 0)
          state
          (let [pruned (reduce-kv
                        (fn [acc b-hash entries]
                          (let [kept (filterv (fn [entry]
                                                (let [v-ep (or (get-in entry [:vote :epoch])
                                                               (:epoch entry))]
                                                  (and (integer? v-ep)
                                                       (> (long v-ep) fin-ep))))
                                              (or entries []))]
                            (if (seq kept)
                              (assoc acc b-hash kept)
                              acc)))
                        {}
                        fv)]
            (assoc state :future-votes pruned)))))))

(defn prune-block-vote-proofs
  "Prunes :block-vote-proofs for finalized blocks, retaining proofs only for
   {non-finalized blocks} U {:latest-finalized-block-hash} so `build-state-checkpoint`
   always has :notarization-proofs for the latest finalized block (BIP-027 S1.3)."
  [state]
  (let [proofs (:block-vote-proofs state)]
    (if (or (not (map? proofs)) (empty? proofs))
      state
      (let [blocks (or (:blocks state) {})
            finalized (or (:finalized-blocks state) #{})
            executed (or (:executed-finalized-blocks state) #{})
            all-finalized (if (seq executed) (set/union finalized executed) finalized)
            latest-fin (or (:latest-finalized-block-hash state)
                           (when (seq all-finalized)
                             (reduce (fn [best h]
                                       (if (or (nil? best)
                                               (> (long (or (get-in blocks [h :epoch]) -1))
                                                  (long (or (get-in blocks [best :epoch]) -1))))
                                         h
                                         best))
                                     nil
                                     all-finalized)))
            pruned (reduce-kv
                    (fn [acc b-hash v]
                      (if (or (= b-hash latest-fin)
                              (and (not (contains? all-finalized b-hash))
                                   (or (empty? blocks) (contains? blocks b-hash))))
                        (assoc acc b-hash v)
                        acc))
                    {}
                    proofs)]
        (assoc state :block-vote-proofs pruned)))))

(defn prune-streamlet-state
  "Prunes Streamlet state beyond retention epoch threshold to bound memory.
   Retains :head-hash, :latest-finalized-block-hash, and any unexecuted ancestor chain
   back to the executed root regardless of epoch.
   Always prunes stale :future-votes (epoch <= finalized-epoch, S1.2).
   Note: In-memory :block-vote-proofs follow the bounded retention window so live peers
   can serve BIP-019 ancestor-sync bundles (`collect-notarized-ancestors`), while hot
   disk snapshots prune finalized :block-vote-proofs via `prune-block-vote-proofs`
   in `core/mesh.cljc:strip-unserializable-state` (BIP-027 S1.3).
   Updates cumulative :pruned-notarized-count and :pruned-finalized-count."
  [state]
  (let [retention (or (get-in state [:config :streamlet-retention-epochs])
                      (:streamlet-retention-epochs state)
                      default-streamlet-retention-epochs)
        current-epoch (or (:epoch state) 0)
        cutoff (- current-epoch (long retention))
        head-hash (get state :head-hash "genesis")]
    (if (or (<= cutoff 0) (= head-hash "genesis"))
      (prune-future-votes state)
      (let [blocks (:blocks state)
            state-with-depths (-> (reduce record-block-depth state (keys blocks))
                                  (record-executed-root-depths
                                   (set/union (or (:executed-finalized-blocks state) #{})
                                              (or (:finalized-blocks state) #{}))))
            latest-finalized (:latest-finalized-block-hash state-with-depths)
            protected-hashes (protected-ancestor-chain-hashes state-with-depths)
            expired-hashes (into #{}
                                 (keep (fn [[h b]]
                                         (when (and (< (schema/long0 (:epoch b)) cutoff)
                                                    (not= h head-hash)
                                                    (not= h latest-finalized)
                                                    (not (contains? protected-hashes h)))
                                           h)))
                                 blocks)
            voted-epochs (into #{} (filter #(>= (long %) cutoff)) (get state-with-depths :voted-epochs #{}))
            epoch-voters (into {} (filter (fn [[ep _]] (>= (long ep) cutoff))) (get state-with-depths :epoch-voters {}))
            retained-blocks (reduce dissoc blocks expired-hashes)
            bounded-wire-cache (when-let [wc (:ancestor-wire-size-cache state-with-depths)]
                                 (select-keys wc (keys retained-blocks)))
            parent-boundary-hashes (set (keep :parent-hash (vals retained-blocks)))
            allowed-depth-hashes (set/union (set (keys retained-blocks))
                                            parent-boundary-hashes
                                            protected-hashes
                                            (disj (hash-set head-hash latest-finalized "genesis") nil))
            bounded-depths (select-keys (:block-depths state-with-depths {}) allowed-depth-hashes)]
        (if (empty? expired-hashes)
          (-> (cond-> (assoc state-with-depths
                             :block-depths bounded-depths
                             :voted-epochs voted-epochs
                             :epoch-voters epoch-voters)
                (some? bounded-wire-cache) (assoc :ancestor-wire-size-cache bounded-wire-cache))
              prune-future-votes)
          (let [notarized (get state-with-depths :notarized-blocks #{})
                finalized (get state-with-depths :finalized-blocks #{})
                pruned-notarized (count (set/intersection notarized expired-hashes))
                pruned-finalized (count (set/intersection finalized expired-hashes))
                cum-pruned-notarized (+ (schema/long0 (:pruned-notarized-count state-with-depths)) pruned-notarized)
                cum-pruned-finalized (+ (schema/long0 (:pruned-finalized-count state-with-depths)) pruned-finalized)]
            (-> state-with-depths
                (update :blocks #(reduce dissoc (or % {}) expired-hashes))
                (update :notarized-blocks #(set/difference (or % #{}) expired-hashes))
                (update :finalized-blocks #(set/difference (or % #{}) expired-hashes))
                (update :block-votes #(reduce dissoc (or % {}) expired-hashes))
                (update :block-vote-proofs #(reduce dissoc (or % {}) expired-hashes))
                (cond-> (some? bounded-wire-cache) (assoc :ancestor-wire-size-cache bounded-wire-cache))
                (assoc :block-depths bounded-depths
                       :voted-epochs voted-epochs
                       :epoch-voters epoch-voters
                       :pruned-notarized-count cum-pruned-notarized
                       :pruned-finalized-count cum-pruned-finalized)
                prune-future-votes)))))))

(defn extract-peer-hexes
  "Extracts a sorted vector of peer public key hex strings from state."
  [state]
  (cond
    (seq (:peers-map state))
    (vec (sort (keys (:peers-map state))))

    (and (contains? state :peers-map) (empty? (:peers-map state)))
    []

    (:node-pubkey state)
    [(:node-pubkey state)]

    :else
    []))

(defn extract-validator-hexes
  "Extracts a sorted vector of Streamlet BFT committee validator public key hex strings from state.
   When :validators (or [:config :validators]) is non-empty, returns sorted vector of :validators;
   otherwise falls back to extract-peer-hexes."
  [state]
  (let [vals-coll (or (when (seq (:validators state)) (:validators state))
                      (when (seq (get-in state [:config :validators])) (get-in state [:config :validators])))]
    (if (seq vals-coll)
      (vec (sort (if (map? vals-coll) (keys vals-coll) vals-coll)))
      (extract-peer-hexes state))))

(defn- total-node-count
  "Determines the Streamlet BFT committee size from state or validator set."
  [state validator-hexes]
  (if (or (seq (:validators state)) (seq (get-in state [:config :validators])))
    (max 1 (count validator-hexes))
    (or (:total-nodes state)
        (when (seq validator-hexes) (count validator-hexes))
        1)))

(defn normalize-validator-hex
  "Normalizes a validator public key hex string for canonical committee matching (BIP-026 §1.2 P2.1, B4):
   - 64-char raw Ed25519 hex -> lowercase 88-char SPKI hex (`302a300506032b6570032100` + raw)
   - 88-char SPKI Ed25519 hex -> lowercase 88-char SPKI hex
   - Other non-Ed25519 synthetic test identifiers -> string form unchanged."
  [pk]
  (when (some? pk)
    (let [s (if (keyword? pk) (name pk) (str pk))
          low (str/lower-case s)]
      (cond
        (str/starts-with? low "echp1")
        (when (:ok? (bech32m/bech32m->principal low)) low)

        (and (= 64 (count low)) (re-matches #"[0-9a-f]{64}" low))
        (str principal/ed25519-spki-prefix-hex low)

        (and (= 88 (count low)) (re-matches #"[0-9a-f]{88}" low))
        low

        :else s))))

(defn resolve-validator-key
  "Resolves a validator's epoch signing key descriptor `{:alg :pk-bytes}` strictly from
   `:validator-keys` in `state` (never `hex->bytes(id)` for v1 `echp1...` Principal IDs)."
  [state validator-id]
  (when (and (map? (:validator-keys state)) (string? validator-id))
    (let [norm (normalize-validator-hex validator-id)]
      (or (get-in state [:validator-keys validator-id])
          (when norm (get-in state [:validator-keys norm]))))))

(defn sign-vote-principal
  "Signs a Streamlet vote payload under context `:vote` using a validator's ML-DSA-65 key
   (avoiding repeating 1,952 B pubkeys per vote; verifiers resolve via epoch `:validator-keys`)."
  ([validator-id key-desc vote-payload-bytes]
   (sign-vote-principal validator-id key-desc vote-payload-bytes (pqc/default-mldsa65-provider)))
  ([validator-id {:keys [alg sk-bytes]} vote-payload-bytes dsa-provider]
   (let [ctx-res (principal/wrap-context-bytes :vote vote-payload-bytes)]
     (cond
       (not (:ok? ctx-res)) ctx-res
       (not= :mldsa65 alg) {:ok? false :error :unsupported-validator-alg
                            :diagnose {:fx/type :fx/diagnose :reason :unsupported-validator-alg :alg alg}}
       :else
       (let [sres (pqc/mldsa65-sign dsa-provider sk-bytes (:bytes ctx-res))]
         (if-not (:ok? sres)
           sres
           {:ok? true
            :validator-id (normalize-validator-hex validator-id)
            :alg :mldsa65
            :sig (:signature sres)}))))))

(defn verify-vote-principal
  "Verifies a compact ML-DSA-65 Streamlet vote under context `:vote` against epoch `:validator-keys`
   in `state`, checking both key-to-Principal-ID binding and FIPS 204 ML-DSA-65 signature."
  ([state validator-id vote-payload-bytes sig-bytes]
   (verify-vote-principal state validator-id vote-payload-bytes sig-bytes (pqc/default-mldsa65-provider)))
  ([state validator-id vote-payload-bytes sig-bytes dsa-provider]
   (let [kdesc (resolve-validator-key state validator-id)
         ctx-res (principal/wrap-context-bytes :vote vote-payload-bytes)]
     (cond
       (not (:ok? ctx-res)) ctx-res
       (nil? kdesc) {:ok? false :error :unknown-validator-key
                     :diagnose {:fx/type :fx/diagnose :reason :unknown-validator-key :validator-id validator-id}}
       (not= :mldsa65 (:alg kdesc)) {:ok? false :error :unsupported-validator-alg
                                     :diagnose {:fx/type :fx/diagnose :reason :unsupported-validator-alg :alg (:alg kdesc)}}
       :else
       (let [derived (principal/derive-principal-id :mldsa65 (:pk-bytes kdesc))]
         (cond
           (not (:ok? derived)) derived
           (not= (:principal-id derived) (normalize-validator-hex validator-id))
           {:ok? false :error :principal-id-binding-mismatch
            :diagnose {:fx/type :fx/diagnose :reason :principal-id-binding-mismatch :validator-id validator-id}}
           :else
           (pqc/mldsa65-verify dsa-provider (:pk-bytes kdesc) (:bytes ctx-res) sig-bytes)))))))

(defn same-validator-key?
  "Returns true iff `a` and `b` denote the same validator public key under canonical 64/88-hex normalization."
  [a b]
  (and (some? a) (some? b)
       (= (normalize-validator-hex a) (normalize-validator-hex b))))

(defn resolve-peer-pubkey-bytes
  "Resolves the peer's public key byte array strictly from :peers-map in state,
   reconciling 64-char raw hex and 88-char SPKI hex aliases (BIP-026 §1.2 P2.1, B4).
   Returns nil if peer-hex is not present in :peers-map."
  [state peer-hex]
  (when (and (map? (:peers-map state)) (string? peer-hex))
    (let [pm (:peers-map state)
          norm (normalize-validator-hex peer-hex)
          raw-64 (when (and (string? norm) (= 88 (count norm)) (str/starts-with? norm principal/ed25519-spki-prefix-hex))
                   (subs norm 24))
          entry (cond
                  (contains? pm peer-hex) (get pm peer-hex)
                  (and norm (contains? pm norm)) (get pm norm)
                  (and raw-64 (contains? pm raw-64)) (get pm raw-64)
                  :else nil)]
      (cond
        (fressian/bytes? entry) entry
        (string? entry) (platform/safe-try #(basalt/hex->bytes entry))
        :else nil))))

(defn committee-at-epoch
  "BIP-024 §2.5 (Blocker 4): Resolves the active committee entry from epoch-indexed
   `:validator-set-history` `{epoch-effective -> {:committee [...] :quorum-threshold q ...}}`
   for the given `epoch`. Returns nil if no entry is effective at or before `epoch`."
  [validator-set-history epoch]
  (when (and (map? validator-set-history) (seq validator-set-history) (integer? epoch))
    (let [ep (long epoch)
          eligible (filter #(<= (long %) ep) (keys validator-set-history))]
      (when (seq eligible)
        (get validator-set-history (apply max eligible))))))

(defn resolve-active-validators
  "BIP-024 §2.5 Anti-Downgrade Rule (F2) + BIP-026 §1.2 P2.1 (B4):
   Resolves the active committee for `target-epoch` from `:validator-set-history` with canonical
   64/88-hex normalization. Static `:config :validators` fallback is permitted strictly iff
   `last-finalized-epoch == 0` (or `:strict-validator-history?` is false)."
  ([state]
   (resolve-active-validators state (or (:epoch state) (:last-finalized-epoch state) (:last-executed-finalized-epoch state) 0)))
  ([state target-epoch]
   (let [history (:validator-set-history state)
         last-fin (long (or (:last-finalized-epoch state) (:last-executed-finalized-epoch state) 0))
         entry (committee-at-epoch history (schema/long0 target-epoch))
         strict? (or (boolean (:strict-validator-history? state))
                     (boolean (get-in state [:config :strict-validator-history?])))]
     (cond
       entry
       (let [norm-comm (vec (sort (distinct (keep normalize-validator-hex (:committee entry)))))]
         {:ok? true
          :from-history? true
          :validators norm-comm
          :quorum-threshold (or (:quorum-threshold entry)
                                (quorum-threshold (count norm-comm)))})

       (and strict? (>= last-fin 1))
       {:ok? false
        :error :static-validator-fallback-forbidden
        :effects [{:fx/type :fx/diagnose
                   :reason :static-validator-fallback-forbidden
                   :last-finalized-epoch last-fin}]}

       :else
       (let [vhex (vec (sort (distinct (keep normalize-validator-hex (extract-validator-hexes state)))))]
         {:ok? true
          :from-history? false
          :validators vhex
          :quorum-threshold (quorum-threshold (total-node-count state vhex))})))))

(defn valid-block-proposal?
  "Validates a block proposal event against state:
   - event and block must be maps
   - :peers-map must be non-empty
   - epoch must be a positive integer
   - proposer must be a string, in :peers-map, and in the Streamlet BFT committee active at `(:epoch block)`
     (enforcing `resolve-active-validators` anti-downgrade guard, F2, and 64/88-hex canonicalization, B4)
   - proposer must match expected round-robin leader for epoch
   - if :sender is present on event, must equal (:proposer block)
   - proposer signature must be valid Ed25519 signature verified by proposer's pubkey bytes"
  [state event]
  (boolean
   (when (and (map? state) (map? event) (map? (:block event)))
     (let [block (:block event)
           epoch (:epoch block)
           active-res (resolve-active-validators state epoch)]
       (when (:ok? active-res)
         (let [validator-hexes (:validators active-res)
               validator-set (set validator-hexes)
               total-nodes (if (:from-history? active-res)
                             (count validator-hexes)
                             (total-node-count state validator-hexes))
               proposer (:proposer block)
               norm-proposer (when (string? proposer) (normalize-validator-hex proposer))
               sender (:sender event)
               sender-hex (cond
                            (string? sender) sender
                            (fressian/bytes? sender) (bytes->hex sender)
                            :else nil)]
           (when (and (seq (:peers-map state))
                      (seq validator-hexes)
                      (integer? epoch)
                      (pos? epoch)
                      (string? proposer)
                      (contains? validator-set norm-proposer)
                      (pos? total-nodes)
                      (or (nil? sender) (same-validator-key? sender-hex proposer)))
             (let [expected-leader (nth validator-hexes (mod epoch total-nodes))
                   proposer-pk (resolve-peer-pubkey-bytes state proposer)]
               (and expected-leader
                    (same-validator-key? proposer expected-leader)
                    proposer-pk
                    (verify-block-signature block proposer-pk (state-pqc-opts state)))))))))))

(defn- extract-targets
  "Determines target destinations for outgoing network commands.
   Prefers explicit :targets override, otherwise falls back to keys of :peers-map."
  [state]
  (cond
    (:targets state) (:targets state)
    (:peers-map state) (keys (:peers-map state))
    :else []))

(defn- extract-local-pubkey-bytes
  "Extracts the local node's public key as a byte array."
  [state]
  (or (get-in state [:keypair :public])
      (get-in state [:keys :public])
      (when-let [hex (:node-pubkey state)]
        (platform/safe-try #(basalt/hex->bytes hex)))))

(defn- extract-sender-pubkey-bytes
  "Resolves the sender's public key bytes strictly from :peers-map in state.
   Returns nil if sender is absent from :peers-map or sender-hex is nil."
  [state event]
  (let [sender (:sender event)
        sender-hex (cond
                     (string? sender) sender
                     (fressian/bytes? sender) (bytes->hex sender)
                     (fressian/bytes? (:sender-pubkey-bytes event)) (bytes->hex (:sender-pubkey-bytes event))
                     :else nil)]
    (when sender-hex
      (resolve-peer-pubkey-bytes state sender-hex))))

(defn- update-head-hash
  "Updates :head-hash in state to the maximal length notarized chain head.
   Guards against cyclic chains by ignoring cyclic notarized heads and falling back to genesis."
  [state]
  (let [state (repair-corrupt-block-depths state)
        notarized (:notarized-blocks state)
        blocks (:blocks state)
        depths (:block-depths state)
        candidates (keep (fn [h]
                           (let [len (chain-length blocks h depths)]
                             (when (pos? len)
                               {:hash h
                                :len len
                                :epoch (get-in blocks [h :epoch] -1)})))
                         notarized)
        head-hash (if (empty? candidates)
                    "genesis"
                    (:hash (last (sort-by (juxt :len :epoch) candidates))))]
    (assoc state :head-hash head-hash)))

(defn- apply-future-votes
  "Applies any votes buffered in :future-votes for block-hash whose epoch > finalized-epoch,
   and prunes stale :future-votes entries <= finalized-epoch (BIP-027 S1.2)."
  [state block-hash total-nodes]
  (let [fin-ep (finalized-epoch state)
        future-votes (filterv (fn [entry]
                                (let [v-ep (or (get-in entry [:vote :epoch])
                                               (:epoch entry))]
                                  (or (<= fin-ep 0)
                                      (and (integer? v-ep) (> (long v-ep) fin-ep)))))
                              (get-in state [:future-votes block-hash] []))
        state-with-votes (reduce (fn [s {:keys [vote sender-pubkey-bytes]}]
                                   (accumulate-vote s vote sender-pubkey-bytes total-nodes))
                                 state
                                 future-votes)]
    (if (contains? state-with-votes :future-votes)
      (-> state-with-votes
          (update :future-votes dissoc block-hash)
          prune-future-votes)
      state-with-votes)))

(defn- buffer-future-vote
  "Buffers a vote whose block is not yet known in state.
   Drops votes whose epoch is <= finalized-epoch (BIP-027 S1.2)."
  [state vote sender-pubkey-bytes]
  (let [fin-ep (finalized-epoch state)
        v-ep (:epoch vote)]
    (if (and (pos? fin-ep) (integer? v-ep) (<= (long v-ep) fin-ep))
      state
      (let [b-hash (:block-hash vote)
            future-votes (get-in state [:future-votes b-hash] [])
            sig (:voter-signature vote)
            already? (some (fn [v] (= (:voter-signature (:vote v)) sig)) future-votes)]
        (if (or already? (nil? sender-pubkey-bytes))
          state
          (assoc-in state [:future-votes b-hash]
                    (conj future-votes {:vote vote :sender-pubkey-bytes sender-pubkey-bytes})))))))

(defn- extract-notarized-ancestors-with-hashes
  "Internal helper returning `{:ancestors [...] :hashes [...]}` so leader tick truncation
   can index `:ancestor-wire-size-cache` directly by block hash with zero re-hashing."
  [state parent-hash max-depth]
  (let [blocks (get state :blocks {})
        notarized (get state :notarized-blocks #{})]
    (loop [curr-hash parent-hash
           depth 0
           visited #{parent-hash}
           acc []
           hashes []]
      (if (or (>= depth max-depth)
              (= "genesis" curr-hash)
              (not (contains? notarized curr-hash)))
        {:ancestors acc :hashes hashes}
        (if-let [block (get blocks curr-hash)]
          (let [p-hash (:parent-hash block)
                active-res (resolve-active-validators state (or (:epoch block) (:epoch state) 0))
                threshold (if (:ok? active-res)
                            (:quorum-threshold active-res)
                            (let [vhex (extract-validator-hexes state)]
                              (quorum-threshold (total-node-count state vhex))))
                vote-proofs (get-in state [:block-vote-proofs curr-hash] {})
                bundled-votes (when (>= (count vote-proofs) threshold)
                                (->> vote-proofs
                                     (sort-by (fn [[voter v]]
                                                [(if (map? (:principal-proof v)) 0 1) (str voter)]))
                                     (take threshold)
                                     (into {})))
                bundled-entry (when bundled-votes
                                {:block block :votes bundled-votes})
                next-acc (if bundled-entry (conj acc bundled-entry) acc)
                next-hashes (if bundled-entry (conj hashes curr-hash) hashes)]
            (if (contains? visited p-hash)
              {:ancestors next-acc :hashes next-hashes}
              (recur p-hash (inc depth) (conj visited p-hash) next-acc next-hashes)))
          {:ancestors acc :hashes hashes})))))

(defn extract-notarized-ancestors
  "Extracts a vector of up to max-depth notarized ancestor blocks walking back from parent-hash in state.
   Bundles each notarized ancestor as {:block block :votes vote-proofs} with verified quorum vote proofs
   using epoch-indexed active committee resolution (BIP-026 §1.2 P2.1, B4).
   Guards against cycles using a visited set."
  [state parent-hash max-depth]
  (:ancestors (extract-notarized-ancestors-with-hashes state parent-hash max-depth)))

(defn verify-ancestor-quorum
  "Verifies that an ancestor entry contains a valid block proposal within max-epoch-catchup-delta
   and a quorum of validly signed votes from the Streamlet BFT committee active at `(:epoch block)`
   (resolving `:validator-set-history` and enforcing `resolve-active-validators` anti-downgrade, BIP-024 §2.5 / F2)."
  [state ancestor-entry]
  (if-not (and (map? ancestor-entry)
               (map? (:block ancestor-entry))
               (map? (:votes ancestor-entry)))
    {:valid? false}
    (let [block (:block ancestor-entry)
          votes-map (:votes ancestor-entry)
          raw-ep (:epoch block)
          curr-ep (let [e (:epoch state)] (if (integer? e) e 0))
          max-d (let [d (:max-epoch-catchup-delta state)] (if (integer? d) d max-epoch-catchup-delta))
          ep-in-range? (and (integer? raw-ep)
                            (not (neg? raw-ep))
                            (<= raw-ep 9007199254740991))
          epoch-ok? (and ep-in-range?
                         (<= raw-ep (+ curr-ep max-d)))
          active-res (when epoch-ok?
                       (resolve-active-validators state raw-ep))
          proposal-ok? (and epoch-ok? (:ok? active-res) (valid-block-proposal? state {:block block}))]
      (if-not proposal-ok?
        (cond-> {:valid? false}
          (and active-res (not (:ok? active-res)))
          (assoc :error (:error active-res) :effects (:effects active-res)))
        (let [b-hash (hash-block block)
              validator-set (set (:validators active-res))
              threshold (schema/long0 (:quorum-threshold active-res))
              pqc-opts (state-pqc-opts state)
              rot-reg (:rotation-registry state)
              matching-votes (keep (fn [[voter-hex vote]]
                                     (let [cv (when (string? voter-hex) (normalize-validator-hex voter-hex))]
                                       (when (and cv (map? vote) (= (:block-hash vote) b-hash))
                                         [cv {:raw voter-hex :vote vote}])))
                                   votes-map)
              vt-res (when (pos? threshold)
                       (principal/verify-threshold
                        validator-set
                        (fressian/utf8->bytes b-hash)
                        matching-votes
                        threshold
                        {:rotation-registry rot-reg
                         :verify-entry-fn (fn [cv {:keys [raw vote]} _ _]
                                            (let [pk (or (when (str/starts-with? cv "echp1") (resolve-validator-key state cv))
                                                         (resolve-peer-pubkey-bytes state raw))]
                                              {:ok? (boolean (and pk (verify-vote-signature vote pk pqc-opts)))
                                               :entry vote}))}))
              verified-votes (into {} (map (fn [[k {:keys [sig]}]] [(normalize-validator-hex k) sig]))
                                   (:verified-entries vt-res))]
          {:valid? (boolean (:ok? vt-res))
           :b-hash b-hash
           :block block
           :voter-set (set (keys verified-votes))
           :vote-proofs verified-votes})))))

(defn resolve-min-epoch-dwell-ms
  "Resolves the minimum wall-clock dwell time (in ms) before a local :tick may advance
   :epoch again after a prior epoch advance (`BIP-019-SOAK-F1`).
   Defaults to half of `:tick-interval-ms` (or `:epoch-length-ms`) when configured;
   returns 0 when no positive tick interval is present."
  [state]
  (let [explicit (or (get-in state [:config :min-epoch-dwell-ms])
                     (:min-epoch-dwell-ms state))]
    (if (some? explicit)
      (max 0 (long explicit))
      (let [tick-ms (or (get-in state [:config :tick-interval-ms])
                        (:tick-interval-ms state)
                        (get-in state [:config :epoch-length-ms])
                        (:epoch-length-ms state)
                        0)]
        (if (pos? (long tick-ms))
          (quot (long tick-ms) 2)
          0)))))

(defn tick-suppressed?
  "Returns true when a local `:tick` event carrying `:now-ms` arrives within
   `min-epoch-dwell-ms` of `:epoch-started-at-ms`, preventing wall-clock-aligned
   timers from double-ticking into sibling forks right after a peer's proposal
   already advanced `:epoch` for the current slot (`BIP-019-SOAK-F1`).
   Never suppresses when `:now-ms` or `:epoch-started-at-ms` is absent, when
   `min-epoch-dwell-ms` <= 0, or on backwards clock steps (`elapsed < 0`)."
  [state event]
  (let [now-ms (:now-ms event)
        started-at (:epoch-started-at-ms state)
        min-dwell (resolve-min-epoch-dwell-ms state)]
    (boolean
     (and (integer? now-ms)
          (integer? started-at)
          (pos? min-dwell)
          (let [elapsed (- (long now-ms) (long started-at))]
            (and (>= elapsed 0)
                 (< elapsed min-dwell)))))))

(defn- advance-epoch
  "Advances `:epoch` to `(max old-epoch target-epoch)`. Only updates `:epoch-started-at-ms`
   when `:epoch` strictly increases and `now-ms` is an integer (immune to Byzantine replay
   of old or same-epoch messages)."
  [state target-epoch now-ms]
  (let [old-ep (schema/long0 (:epoch state))
        new-ep (max old-ep (long target-epoch))]
    (if (> new-ep old-ep)
      (cond-> (assoc state :epoch new-ep)
        (integer? now-ms) (assoc :epoch-started-at-ms (long now-ms)))
      state)))

(defn- advance-epoch-on-proposal
  "Advances `:epoch` to `(max old-epoch block-epoch)` and records `:epoch-started-at-ms`.
   Also refreshes `:epoch-started-at-ms` at most ONCE per epoch (guarded by
   `:last-proposal-dwell-epoch`) when the first valid leader proposal for the current
   epoch arrives, allowing a node that ticked early across the dwell boundary to
   re-synchronize with the committee while remaining immune to Byzantine replay or
   same-epoch equivocation (`BIP-019-SOAK-F2`)."
  [state block-epoch now-ms]
  (let [old-ep (schema/long0 (:epoch state))
        b-ep (long block-epoch)
        last-dwell-ep (:last-proposal-dwell-epoch state)]
    (cond
      (> b-ep old-ep)
      (cond-> (assoc state :epoch b-ep :last-proposal-dwell-epoch b-ep)
        (integer? now-ms) (assoc :epoch-started-at-ms (long now-ms)))

      (and (= b-ep old-ep)
           (integer? now-ms)
           (not= b-ep last-dwell-ep))
      (assoc state
             :epoch-started-at-ms (long now-ms)
             :last-proposal-dwell-epoch b-ep)

      :else
      state)))

(defn- max-prior-notarized-depth
  "Returns the maximum valid cached depth among existing `:notarized-blocks` whose epoch
   is strictly less than `target-epoch`. Used when anchoring a disconnected quorum-verified
   ancestor fragment after a stale-snapshot restart (`BIP-019-SOAK-F2`) so the live
   quorum-certified chain immediately supersedes stale pre-restart snapshot heads while
   strictly preserving `depth <= epoch`."
  [state target-epoch]
  (let [blocks (:blocks state)
        depths (:block-depths state)
        target-ep (long target-epoch)]
    (reduce (fn [mx h]
              (if-let [b (get blocks h)]
                (let [b-ep (schema/long0 (:epoch b))
                      d (long (get depths h 0))]
                  (if (and (< b-ep target-ep) (pos? d) (<= d b-ep))
                    (max mx d)
                    mx))
                mx))
            0
            (:notarized-blocks state))))

(defn- already-notarized-ancestor-hit?
  "Returns true when an ancestor entry can safely skip `verify-ancestor-quorum` because:
   - entry, :block, and :votes are maps;
   - block :epoch is a positive integer within safe JS/JVM long bounds and catchup horizon;
   - locally computed `(hash-block block)` (never caller-supplied `:hash`) is in
     `:notarized-blocks` and matches the exact stored `:blocks` entry;
   - `:block-depths` has a positive integer entry for `b-hash`;
   - `:block-vote-proofs` already retains `>= quorum-threshold` verified proofs for the
     active committee at `(:epoch block)` (ensuring downstream re-proposal stays quorum-complete)."
  [state entry]
  (when (and (map? entry)
             (map? (:block entry))
             (map? (:votes entry)))
    (let [block (:block entry)
          raw-ep (:epoch block)
          curr-ep (let [e (:epoch state)] (if (integer? e) e 0))
          max-d (let [d (:max-epoch-catchup-delta state)] (if (integer? d) d max-epoch-catchup-delta))]
      (when (and (integer? raw-ep)
                 (pos? raw-ep)
                 (<= raw-ep 9007199254740991)
                 (<= raw-ep (+ curr-ep max-d)))
        (let [b-hash (hash-block block)
              depth (when b-hash (get (:block-depths state) b-hash))
              existing-proofs (when b-hash (get (:block-vote-proofs state) b-hash))]
          (boolean
           (and (some? b-hash)
                (contains? (:notarized-blocks state) b-hash)
                (contains? (:blocks state) b-hash)
                (= (get (:blocks state) b-hash) block)
                (integer? depth)
                (pos? depth)
                (map? existing-proofs)
                (let [active-res (resolve-active-validators state raw-ep)]
                  (and (:ok? active-res)
                       (>= (count existing-proofs) (:quorum-threshold active-res)))))))))))

(defn ingest-verified-ancestors
  "Ingests verified notarized ancestor blocks into state if they have valid quorum vote proofs
   and do not exceed max-epoch-catchup-delta. Ancestors are processed in ascending epoch order.

   Optimization (Wave 9A / Track 1A): when an ancestor entry matches an already-notarized,
   exact stored block with positive depth and `>= quorum-threshold` retained proofs in
   `:block-vote-proofs` (within safe integer and horizon bounds), re-verification of bundled
   vote signatures and redundant merging of extra `:block-votes`/`:block-vote-proofs` are
   intentionally skipped (incrementing `:diagnostics :ancestor-ingest-skipped-notarized`) while
   `advance-epoch` still runs. Unknown, unnotarized, mismatched, under-proven, out-of-horizon,
   missing-depth, or malformed entries take the full fail-closed `verify-ancestor-quorum` path."
  ([state ancestors]
   (ingest-verified-ancestors state ancestors nil))
  ([state ancestors now-ms]
   (let [sorted-ancestors (sort-by (fn [entry] (or (get-in entry [:block :epoch]) 0)) ancestors)]
     (reduce (fn [s entry]
               (if (already-notarized-ancestor-hit? s entry)
                 (-> s
                     (update :diagnostics update :ancestor-ingest-skipped-notarized schema/inc0)
                     (advance-epoch (get-in entry [:block :epoch]) now-ms))
                 (let [res (verify-ancestor-quorum s entry)]
                   (if (:valid? res)
                     (let [b-hash (:b-hash res)
                           block (:block res)
                           s-with-depth (-> s
                                            (assoc-in [:blocks b-hash] block)
                                            (record-block-depth b-hash))
                           ;; Never seed depth from :epoch or :last-executed-finalized-epoch when
                           ;; parent is unknown; anchor above any strictly older notarized depth
                           ;; (clamped to <= epoch) so stale-snapshot restarts never invert head
                           ;; selection (`BIP-019-SOAK-F2`) while keeping depth <= epoch.
                           s-anchored (if (not (contains? (:block-depths s-with-depth) b-hash))
                                        (let [ep (schema/long0 (:epoch block) 1)]
                                          (if (> ep 1)
                                            (let [prior-max (max-prior-notarized-depth s-with-depth ep)
                                                  parent-depth (min (dec ep) (max 1 prior-max))
                                                  block-depth (inc parent-depth)]
                                              (cond-> (-> s-with-depth
                                                          (assoc-in [:block-depths (:parent-hash block)] parent-depth)
                                                          (assoc-in [:block-depths b-hash] block-depth))
                                                (pos? prior-max)
                                                (fx/record-diag :ancestor-sync-reanchored)))
                                            (assoc-in s-with-depth [:block-depths b-hash] 1)))
                                        s-with-depth)]
                       (-> s-anchored
                           (update-in [:block-votes b-hash] (fnil into #{}) (:voter-set res))
                           (update-in [:block-vote-proofs b-hash] merge (:vote-proofs res))
                           (update :notarized-blocks (fnil conj #{}) b-hash)
                           (advance-epoch (:epoch block) now-ms)))
                     s))))
             state
             sorted-ancestors))))

(defn- value-wire-len-token
  "Returns a pure deterministic structural length/value token for vote map values
   without ever relying on byte-array identity hashes."
  [v]
  (cond
    (nil? v) [:nil]
    (string? v) [:str (count v) v]
    (fressian/bytes? v) [:bytes (fressian/count-bytes v)]
    (integer? v) [:int (long v)]
    (boolean? v) [:bool v]
    (keyword? v) [:kw v]
    (map? v) [:map (count v)
              (mapv (fn [[k val]]
                      [(str k) (value-wire-len-token val)])
                    (sort-by (comp str key) v))]
    (sequential? v) [:seq (count v) (mapv value-wire-len-token v)]
    (set? v) [:set (count v) (vec (sort (map str v)))]
    :else [:other (str v)]))

(def ^:private max-cached-ancestor-wire-bytes
  "Sane upper bound (16 MiB) for a cached ancestor wire byte length (`Axiom 2909 L2`),
   rejecting corrupted or poisoned cache entries."
  (* 16 1024 1024))

(defn- ancestor-entry-fingerprint
  "Pure deterministic value fingerprint for an ancestor entry `{:block b :votes vs}`
   used to validate `:ancestor-wire-size-cache` entries across JVM and ClojureScript.
   Hardened (`Axiom 2909 L1`): includes payload wire-length tokens, extra block fields,
   and all top-level ancestor keys/tokens so arbitrary callers cannot collide on forged
   `:hash` fields or extra keys."
  [block-hash anc]
  (let [b (:block anc)
        vs (:votes anc)
        extra-anc-keys (sort-by str (remove #{:block :votes} (keys anc)))]
    [block-hash
     (when (map? anc)
       (mapv (fn [k] [(str k) (value-wire-len-token (get anc k))]) extra-anc-keys))
     (when (map? b)
       [(:epoch b)
        (:parent-hash b)
        (count (:payloads b))
        (value-wire-len-token (:payloads b))
        (:proposer b)
        (value-wire-len-token (dissoc b :epoch :parent-hash :payloads :proposer))])
     (cond
       (map? vs)
       [:vmap (mapv (fn [[voter v]]
                      [(str voter) (value-wire-len-token v)])
                    (sort-by (comp str key) vs))]

       (sequential? vs)
       [:vseq (count vs) (mapv value-wire-len-token vs)]

       :else [:vother (str vs)])]))

(defn truncate-ancestors-to-wire-budget-with-cache
  "BIP-059 / BUG-NS1-LEADER-CPU-STALL: Pure Sans-IO cached version of
   `truncate-ancestors-to-wire-budget`. Reuses per-ancestor Fressian wire byte lengths
   from `wire-size-cache` (keyed by verified block hash with deterministic value fingerprint
   validation and positive bounded byte-count check) so leader ticks avoid re-encoding
   immutable ML-DSA-65 notarized ancestors on every epoch.
   Returns `{:ancestors kept :cache updated-cache :hits n :misses m}`."
  ([base-propose-cmd ancestors max-wire-bytes wire-size-cache]
   (truncate-ancestors-to-wire-budget-with-cache base-propose-cmd ancestors max-wire-bytes wire-size-cache nil))
  ([base-propose-cmd ancestors max-wire-bytes wire-size-cache ancestor-hashes]
   (let [budget (long (or max-wire-bytes default-max-propose-wire-bytes))
         base-bytes (fressian/count-bytes (fressian/encode-wire base-propose-cmd))
         init-cache (if (map? wire-size-cache) wire-size-cache {})
         n (count ancestors)]
     (loop [idx 0
            kept []
            acc-bytes base-bytes
            cache init-cache
            hits 0
            misses 0]
       (if (>= idx n)
         {:ancestors kept :cache cache :hits hits :misses misses}
         (let [anc (nth ancestors idx)
               b (:block anc)
               ;; Axiom 2909 L1: never blindly trust caller-supplied `(:hash b)` fallback;
               ;; use pre-aligned `ancestor-hashes` from internal extraction or compute `(hash-block b)`.
               b-hash (or (when (and (vector? ancestor-hashes) (< idx (count ancestor-hashes)))
                            (nth ancestor-hashes idx))
                          (when (map? b) (hash-block b)))
               fp (when (some? b-hash) (ancestor-entry-fingerprint b-hash anc))
               cached (when (some? b-hash) (get cache b-hash))
               cached-bytes (when (map? cached) (:wire-bytes cached))
               ;; Axiom 2909 L2: require strictly positive and bounded cached byte count on hit.
               hit? (and (map? cached)
                         (some? fp)
                         (= (:fp cached) fp)
                         (integer? cached-bytes)
                         (pos? (long cached-bytes))
                         (<= (long cached-bytes) max-cached-ancestor-wire-bytes))
               anc-bytes (if hit?
                           (long cached-bytes)
                           (+ 8 (fressian/count-bytes (fressian/encode-wire anc))))
               next-cache (if (or hit? (nil? b-hash))
                            cache
                            (assoc cache b-hash {:fp fp :wire-bytes anc-bytes}))
               next-hits (if hit? (inc hits) hits)
               next-misses (if hit? misses (inc misses))
               next-bytes (+ acc-bytes anc-bytes)]
           (if (<= next-bytes budget)
             (recur (inc idx) (conj kept anc) next-bytes next-cache next-hits next-misses)
             {:ancestors kept :cache next-cache :hits next-hits :misses next-misses})))))))

(defn truncate-ancestors-to-wire-budget
  "Truncates a newest-first vector of notarized ancestor entries to the longest contiguous prefix
   whose encoded :send-propose wire representation does not exceed max-wire-bytes."
  [base-propose-cmd ancestors max-wire-bytes]
  (:ancestors (truncate-ancestors-to-wire-budget-with-cache base-propose-cmd ancestors max-wire-bytes {})))

(defn- handle-tick-event
  "Handles a :tick event: enforces epoch-dwell guard against double-ticking (`BIP-019-SOAK-F1`),
   advances epoch, elects proposer from Streamlet BFT :validators committee, and proposes if local node."
  [state event]
  (if (tick-suppressed? state event)
    (let [curr-ep (schema/long0 (:epoch state))
          elapsed (- (long (:now-ms event)) (long (:epoch-started-at-ms state)))
          min-dwell (resolve-min-epoch-dwell-ms state)
          diag {:fx/type :fx/diagnose
                :reason :tick-suppressed-epoch-already-advanced
                :epoch curr-ep
                :elapsed-ms elapsed
                :min-dwell-ms min-dwell}
          state' (fx/record-diag state :tick-suppressed-epoch-already-advanced)]
      {:state (prune-streamlet-state state') :commands [diag]})
    (let [new-epoch (inc (get state :epoch 0))
          state (-> state
                    (advance-epoch new-epoch (:now-ms event))
                    update-head-hash)
          active-res (resolve-active-validators state new-epoch)
          validator-hexes (if (:ok? active-res) (:validators active-res) [])]
      (if (empty? validator-hexes)
        {:state (prune-streamlet-state state) :commands (vec (or (:effects active-res) []))}
        (let [total-nodes (if (:from-history? active-res)
                            (count validator-hexes)
                            (total-node-count state validator-hexes))
              proposer-idx (mod new-epoch total-nodes)
              proposer-hex (nth validator-hexes proposer-idx)
              is-proposer? (same-validator-key? proposer-hex (:node-pubkey state))]
          (if is-proposer?
            (let [block (propose-block state new-epoch)
                  b-hash (hash-block block)
                  state (-> state
                            (assoc :last-proposal-dwell-epoch new-epoch)
                            (assoc-in [:blocks b-hash] block)
                            (record-block-depth b-hash))
                  vote (cast-vote state block)
                  local-pk (extract-local-pubkey-bytes state)
                  state (if vote
                          (-> state
                              (update :voted-epochs (fnil conj #{}) (:epoch block))
                              (accumulate-vote vote local-pk total-nodes))
                          state)
                  state (apply-future-votes state b-hash total-nodes)
                  state (-> state
                            update-head-hash
                            finalize-prefix)
                  targets (extract-targets state)
                  ancestor-depth (long (or (get-in state [:config :max-ancestor-sync-depth])
                                           (:max-ancestor-sync-depth state)
                                           default-max-ancestor-sync-depth))
                  wire-budget (long (or (get-in state [:config :max-propose-wire-bytes])
                                        (:max-propose-wire-bytes state)
                                        default-max-propose-wire-bytes))
                  extracted (extract-notarized-ancestors-with-hashes state (:parent-hash block) ancestor-depth)
                  raw-ancestors (:ancestors extracted)
                  raw-hashes (:hashes extracted)
                  base-propose {:type :send-propose :targets targets :block block :ancestors []}
                  trunc-res (truncate-ancestors-to-wire-budget-with-cache
                             base-propose raw-ancestors wire-budget
                             (:ancestor-wire-size-cache state) raw-hashes)
                  ancestors (:ancestors trunc-res)
                  state (assoc state :ancestor-wire-size-cache (:cache trunc-res))
                  propose-cmd (assoc base-propose :ancestors ancestors)
                  commands (if vote
                             [propose-cmd
                              {:type :send-vote :targets targets :vote vote}]
                             [propose-cmd])]
              {:state (prune-streamlet-state state) :commands commands})
            {:state (prune-streamlet-state state) :commands []}))))))

(defn- catchup-corroboration-threshold
  "Minimum distinct verified committee validators required to corroborate an out-of-horizon
   epoch jump (`F-EPOCH-1` / `BIP-013`): `f + 1` (at least 2 for N >= 3) so a single Byzantine
   peer can never jump a node's epoch past `max-epoch-catchup-delta`."
  [total-nodes]
  (let [n (max 1 (long total-nodes))
        f (quot (max 0 (dec n)) 3)]
    (if (<= n 1) 1 (max 2 (inc f)))))

(defn- valid-quorum-ancestor-epoch
  "Returns the maximum epoch of any quorum-certified ancestor entry in `ancestors` (verified
   against the epoch-indexed active committee validator set), or nil if none has a valid quorum certificate."
  [state ancestors]
  (when (seq ancestors)
    (reduce (fn [best entry]
              (let [b (:block entry)
                    votes (or (:votes entry) [])
                    ep (when (and (map? b) (integer? (:epoch b))) (long (:epoch b)))
                    active-res (when ep (resolve-active-validators state ep))
                    validator-hexes (if (:ok? active-res) (:validators active-res) [])
                    validator-set (set validator-hexes)
                    total-nodes (if (:from-history? active-res)
                                  (count validator-hexes)
                                  (total-node-count state validator-hexes))
                    q (if (:ok? active-res)
                        (:quorum-threshold active-res)
                        (quorum-threshold total-nodes))]
                (if (and ep (pos? ep) (seq validator-hexes) (>= (count votes) q))
                  (let [b-hash (hash-block b)
                        valid-voters
                        (reduce (fn [acc v]
                                  (let [vhex (schema/kget v :voter-pubkey :voter)
                                        norm-vhex (normalize-validator-hex vhex)]
                                    (if (and (string? vhex)
                                             (contains? validator-set norm-vhex)
                                             (= b-hash (:block-hash v))
                                             (= ep (:epoch v))
                                             (valid-hex-string? (:voter-signature v))
                                             (verify-vote-signature v
                                                                    (or (when (str/starts-with? (schema/lower-trim vhex) "echp1")
                                                                          (resolve-validator-key state vhex))
                                                                        (resolve-peer-pubkey-bytes state vhex)
                                                                        (when (valid-hex-string? vhex) (basalt/hex->bytes vhex)))
                                                                    (state-pqc-opts state)))
                                      (conj acc norm-vhex)
                                      acc)))
                                #{}
                                votes)]
                    (if (>= (count valid-voters) q)
                      (max (or best 0) ep)
                      best))
                  best)))
            nil
            ancestors)))

(defn- record-out-of-horizon-witness
  "Pure F-EPOCH-1 helper: records a verified committee sender's out-of-horizon epoch witness and
   returns `{:jump-to-epoch E-or-nil :state st' :diagnose diag-cmd}`.
   Uses the `(f+1)`-th highest witnessed epoch so a single Byzantine peer cannot pull `:epoch`
   ahead of honest validators."
  [state sender-hex observed-epoch curr-epoch max-delta reason-on-drop ancestors now-ms]
  (let [active-res (resolve-active-validators state curr-epoch)
        validator-hexes (if (:ok? active-res) (:validators active-res) [])
        total-nodes (if (:from-history? active-res)
                      (count validator-hexes)
                      (total-node-count state validator-hexes))
        threshold (catchup-corroboration-threshold total-nodes)
        horizon (+ (long curr-epoch) (long max-delta))
        qc-epoch (valid-quorum-ancestor-epoch state ancestors)
        prev-witnesses (or (:epoch-catchup-witnesses state) {})
        validator-set (set validator-hexes)
        norm-sender (normalize-validator-hex sender-hex)
        witnesses (if (and norm-sender (contains? validator-set norm-sender))
                    (assoc prev-witnesses norm-sender (max (long observed-epoch)
                                                           (long (get prev-witnesses norm-sender 0))))
                    prev-witnesses)
        above-horizon (into {} (filter (fn [[_ ep]] (> (long ep) horizon)) witnesses))
        quorum-epoch (cond
                       (and qc-epoch (> qc-epoch horizon))
                       qc-epoch

                       (>= (count above-horizon) threshold)
                       (let [sorted-desc (vec (sort > (vals above-horizon)))]
                         (long (nth sorted-desc (dec threshold))))

                       :else nil)]
    (if quorum-epoch
      (let [diag {:fx/type :fx/diagnose
                  :reason :quorum-epoch-catchup
                  :from-epoch (long curr-epoch)
                  :to-epoch (long quorum-epoch)
                  :witness-count (count above-horizon)
                  :threshold threshold
                  :qc-backed? (boolean (and qc-epoch (> qc-epoch horizon)))}
            st' (-> state
                    (advance-epoch quorum-epoch now-ms)
                    (assoc :epoch-catchup-witnesses {})
                    (fx/record-diag :quorum-epoch-catchup))]
        {:jump-to-epoch (long quorum-epoch)
         :state st'
         :diagnose diag})
      (let [diag {:fx/type :fx/diagnose
                  :reason reason-on-drop
                  :from-epoch (long curr-epoch)
                  :observed-epoch (long observed-epoch)
                  :max-delta (long max-delta)
                  :witness-count (count above-horizon)
                  :threshold threshold}
            st' (-> state
                    (assoc :epoch-catchup-witnesses above-horizon)
                    (fx/record-diag reason-on-drop))]
        {:jump-to-epoch nil
         :state st'
         :diagnose diag}))))

(defn- process-in-horizon-propose
  [state event extra-cmds]
  (let [block (:block event)
        now-ms (:now-ms event)
        state-with-ancestors (if (seq (:ancestors event))
                               (ingest-verified-ancestors state (:ancestors event) now-ms)
                               state)
        state (advance-epoch-on-proposal state-with-ancestors (:epoch block) now-ms)
        b-hash (hash-block block)
        state (-> state
                  (assoc-in [:blocks b-hash] block)
                  (record-block-depth b-hash))
        parent-hash (:parent-hash block)
        known-parent? (or (= parent-hash "genesis") (contains? (:blocks state) parent-hash))]
    (if known-parent?
      (let [active-res (resolve-active-validators state (:epoch block))
            validator-hexes (if (:ok? active-res) (:validators active-res) [])
            validator-set (set validator-hexes)
            total-nodes (if (:from-history? active-res)
                          (count validator-hexes)
                          (total-node-count state validator-hexes))
            eligible-voter? (contains? validator-set (normalize-validator-hex (:node-pubkey state)))
            vote (when eligible-voter? (cast-vote state block))
            local-pk (extract-local-pubkey-bytes state)
            state (if vote
                    (-> state
                        (update :voted-epochs (fnil conj #{}) (:epoch block))
                        (accumulate-vote vote local-pk total-nodes))
                    state)
            state (apply-future-votes state b-hash total-nodes)
            state (-> state
                      update-head-hash
                      finalize-prefix)
            targets (extract-targets state)
            commands (cond-> (vec extra-cmds)
                       vote (conj {:type :send-vote :targets targets :vote vote}))]
        {:state state :commands commands})
      (let [future-blocks (get state :future-blocks [])
            state (-> state
                      (assoc :future-blocks (conj future-blocks event))
                      update-head-hash
                      finalize-prefix)]
        {:state state :commands (vec extra-cmds)}))))

(defn- handle-propose-event
  "Handles a :receive-propose event: validates proposal fail-closed,
   enforces epoch bounds with F-EPOCH-1 self-healing quorum epoch catch-up,
   ingests verified quorum ancestors, records block and votes (if in :validators committee)."
  [state event]
  (if-not (valid-block-proposal? state event)
    {:state state :commands []}
    (let [block (:block event)
          curr-epoch (schema/long0 (:epoch state))
          max-delta (schema/long0 (:max-epoch-catchup-delta state) max-epoch-catchup-delta)]
      (if (> (long (:epoch block)) (+ curr-epoch max-delta))
        (let [sender-pk (extract-sender-pubkey-bytes state event)
              sender-hex (when sender-pk (bytes->hex sender-pk))
              {:keys [jump-to-epoch state diagnose]}
              (record-out-of-horizon-witness state sender-hex (:epoch block) curr-epoch max-delta
                                             :proposal-exceeds-catchup-delta (:ancestors event) (:now-ms event))]
          (if (and jump-to-epoch (<= (long (:epoch block)) (+ jump-to-epoch max-delta)))
            (process-in-horizon-propose state event [diagnose])
            {:state state :commands [diagnose]}))
        (process-in-horizon-propose state event [])))))

(defn- drain-future-blocks
  "Re-evaluates buffered future block proposals whose parents may now be known."
  [state]
  (let [future-blocks (get state :future-blocks [])]
    (if (empty? future-blocks)
      {:state state :commands []}
      (loop [remaining future-blocks
             curr-state (assoc state :future-blocks [])
             acc-cmds []
             unresolved []]
        (if (empty? remaining)
          {:state (assoc curr-state :future-blocks unresolved)
           :commands acc-cmds}
          (let [event (first remaining)
                block (:block event)
                parent-hash (:parent-hash block)
                known? (or (= parent-hash "genesis")
                           (contains? (:blocks curr-state) parent-hash))]
            (if known?
              (let [{s :state cmds :commands} (handle-propose-event curr-state event)]
                (recur (rest remaining) s (into acc-cmds cmds) unresolved))
              (recur (rest remaining) curr-state acc-cmds (conj unresolved event)))))))))

(defn- handle-vote-event
  "Handles a :receive-vote event: rejects non-committee/Sybil senders, malformed votes, or far-future epochs fail-closed,
   accumulates vote if block is known, or buffers into :future-votes."
  [state event]
  (let [vote (:vote event)
        sender-pk (extract-sender-pubkey-bytes state event)
        sender-hex (when sender-pk (bytes->hex sender-pk))
        b-hash (when (map? vote) (:block-hash vote))
        sig (when (map? vote) (:voter-signature vote))
        epoch (when (map? vote) (:epoch vote))
        curr-epoch (or (:epoch state) 0)
        active-res (resolve-active-validators state (or epoch curr-epoch))
        validator-hexes (if (:ok? active-res) (:validators active-res) [])
        validator-set (set validator-hexes)
        norm-sender (normalize-validator-hex sender-hex)
        max-delta (or (:max-epoch-catchup-delta state) max-epoch-catchup-delta)]
    (if (or (nil? sender-pk)
            (not (contains? validator-set norm-sender))
            (not (string? b-hash))
            (not (valid-hex-string? sig))
            (not (integer? epoch))
            (not (pos? epoch))
            (not (verify-vote-signature vote sender-pk (state-pqc-opts state))))
      {:state state :commands []}
      (if (> (long epoch) (+ (long curr-epoch) (long max-delta)))
        (let [{:keys [jump-to-epoch state diagnose]}
              (record-out-of-horizon-witness state sender-hex epoch curr-epoch max-delta
                                             :vote-exceeds-catchup-delta nil (:now-ms event))]
          (if (and jump-to-epoch (<= (long epoch) (+ jump-to-epoch (long max-delta))))
            (let [state (advance-epoch state epoch (:now-ms event))]
              (if (contains? (:blocks state) b-hash)
                (let [total-nodes (total-node-count state validator-hexes)
                      state (accumulate-vote state vote sender-pk total-nodes)
                      {state :state cmds :commands} (drain-future-blocks state)
                      state (-> state
                                update-head-hash
                                finalize-prefix)]
                  {:state state :commands (into [diagnose] cmds)})
                (let [state (-> (buffer-future-vote state vote sender-pk)
                                update-head-hash
                                finalize-prefix)]
                  {:state state :commands [diagnose]})))
            {:state state :commands [diagnose]}))
        (let [state (advance-epoch state epoch (:now-ms event))]
          (if (contains? (:blocks state) b-hash)
            (let [total-nodes (total-node-count state validator-hexes)
                  state (accumulate-vote state vote sender-pk total-nodes)
                  {state :state cmds :commands} (drain-future-blocks state)
                  state (-> state
                            update-head-hash
                            finalize-prefix)]
              {:state state :commands cmds})
            (let [state (-> (buffer-future-vote state vote sender-pk)
                            update-head-hash
                            finalize-prefix)]
              {:state state :commands []})))))))

(defn handle-streamlet-event
  "Pure state machine reducer for Streamlet BFT nodes.
   Accepts a node state map and an event map, returning:
   {:state new-state :commands [...]}"
  [state event]
  (case (:type event)
    :tick (handle-tick-event state event)
    :receive-propose (handle-propose-event state event)
    :receive-vote (handle-vote-event state event)
    {:state state :commands []}))
