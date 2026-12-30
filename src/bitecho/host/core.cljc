(ns bitecho.host.core
  "Milestone D37 (`BIP-011: Gentoo Host-Layer Migration, On-Network Binhost,
   Unified Pointer-Driven Rolling Upgrades, and Merkle Root-Hash Attestation` / `v0.23.15`).
   100% Pure Sans-IO `.cljc` Engine (Rule 2, Rule 4, Rule 5):
   - `P-HOST-1`: Minimal hardened Gentoo profile family (`default/linux/<arch>/23.0/no-multilib/hardened`,
     OpenRC + `supervise-daemon`, `zram`, isolated `@bitecho-state` Btrfs subvolume)
   - `P-HOST-2`: On-network binhost (`host/gentoo/binpkgs/<arch>/`) `.gpkg.tar` Ed25519 signature
     verification and `:host-target` schema validation
   - `P-HOST-4`: Host rollback reducer (`@rootfs` snapshot restore with `@bitecho-state` immutability)
     and `kexec` kernel update transition reducer
   - `P-HOST-5`: 3-subtree Merkle root-hash attestation (`:os-subtree`, `:runtime-subtree`, `:app-subtree`),
     per-layer Merkle proofs, single-package divergence localization, and reproducibility verification
   - `P-HOST-6`: Unified dynamic rolling upgrade pure reducer (single config-pointer advance rolling
     both `:host-target` binpackages and full-node code host-then-node, with atomic combined mechanical
     rollback on failure in either layer and counted `:diagnose` effects)."
  (:refer-clojure :exclude [bytes?])
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.deploy.core :as deploy]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.schema :as schema]
            [bitecho.state.root :as state-root]
            [clojure.string :as str]
            #?@(:cljs [[bitecho.config :as config]
                       [bitecho.core.circle :as circle]
                       [bitecho.core.infra :as core-infra]
                       [bitecho.core.mesh :as core-mesh]
                       [bitecho.core.protocol.dns :as dns-proto]
                       [bitecho.core.protocol.faucet :as faucet]
                       [bitecho.core.protocol.relay :as relay]
                       [bitecho.core.protocol.stun :as stun-proto]
                       [bitecho.core.record :as core-record]
                       [bitecho.crypto.key-provider :as kp]
                       [bitecho.defense.core :as defense]
                       [bitecho.economy.cell-shadow :as cell-shadow]
                       [bitecho.hub.identity :as hub-identity]
                       [bitecho.observability.core :as obs]
                       [bitecho.ops.incident :as incident]
                       [bitecho.rpc.pipeline :as pipeline]
                       [bitecho.rpc.service-gateway :as service-gw]
                       [bitecho.shell.kernel-exec :as kernel-exec]
                       [bitecho.shell.node :as node-shell]
                       [bitecho.shell.runtime-adapter :as id-shared]
                       [bitecho.shell.server-shared :as server-shared]
                       [bitecho.snapshot.core :as snap]
                       [bitecho.status.core :as status-core]
                       [bitecho.transport.rpc :as transport-rpc]
                       [cljs.reader :as edn]
                       [datachannel.api :as api]
                       [datachannel.dtls :as dtls]
                       [goog.object :as gobj]])))

(def ^:private bytes? fressian/bytes?)

(defn- valid-sha256-hex?
  [s]
  (let [n (schema/normalize-hex s)]
    (boolean (and n (= 64 (count n)) (re-matches #"^[0-9a-f]{64}$" n)))))

;; =============================================================================
;; 1. P-HOST-1: Minimal Hardened Gentoo Profile Family
;; =============================================================================

(def supported-architectures
  "Architectures supported by the BIP-011 Gentoo profile family (`P-HOST-1`)."
  #{"amd64" "arm64"})

(def disallowed-production-packages
  "Compiler toolchain packages excluded from minimal production Gentoo images (`P-HOST-1`)."
  #{"sys-devel/gcc" "sys-devel/clang" "sys-devel/binutils"})

(defn binhost-channel-path
  "Returns the on-network binhost channel prefix for `arch` (`P-HOST-2`)."
  [arch]
  (let [a (str/lower-case (str/trim (str (or arch "amd64"))))]
    (str "host/gentoo/binpkgs/" a "/")))

(defn binhost-package-path
  "Returns the full on-network binhost artifact path for `arch` and `pkg-filename` (`P-HOST-2`)."
  [arch pkg-filename]
  (str (binhost-channel-path arch) (str/replace (str (or pkg-filename "")) #"^/+" "")))

(defn gentoo-profile-spec
  "Returns the canonical P-HOST-1 minimal hardened Gentoo profile specification for `arch`."
  ([arch]
   (gentoo-profile-spec arch nil))
  ([arch opts]
   (let [a (str/lower-case (str/trim (str (or arch "amd64"))))]
     (merge
      {:arch a
       :profile (str "default/linux/" a "/23.0/no-multilib/hardened")
       :init :openrc
       :supervisor :supervise-daemon
       :zram {:enabled? true
              :algo "zstd"
              :percent 100
              :priority 100}
       :subvolumes {:rootfs "@rootfs"
                    :state "@bitecho-state"
                    :state-isolated? true}
       :use-flags ["-X" "-wayland" "-gtk" "-qt5" "-qt6" "-alsa" "-pulseaudio"
                   "-bluetooth" "-cups" "-nls" "-doc" "-examples"
                   "hardened" "pie" "ssp" "zstd"]
       :exclude-packages disallowed-production-packages
       :core-packages ["sys-kernel/gentoo-kernel-bin"
                       "dev-java/openjdk-bin:25"
                       "net-libs/nodejs:22"
                       "sys-apps/openrc"
                       "net-misc/openssh"
                       "sys-fs/btrfs-progs"
                       "sys-apps/kexec-tools"]
       :binhost-channel (binhost-channel-path a)}
      opts))))

(defn validate-profile-spec
  "Validates a P-HOST-1 Gentoo profile specification."
  [profile-spec]
  (let [arch (:arch profile-spec)
        profile (str (:profile profile-spec))
        core-pkgs (set (:core-packages profile-spec))
        has-compiler? (boolean (some disallowed-production-packages core-pkgs))
        errors
        (cond-> []
          (not (contains? supported-architectures arch))
          (conj :unsupported-architecture)

          (not (str/ends-with? profile "/23.0/no-multilib/hardened"))
          (conj :non-hardened-profile)

          (not= :openrc (:init profile-spec))
          (conj :init-must-be-openrc)

          (not= :supervise-daemon (:supervisor profile-spec))
          (conj :supervisor-must-be-supervise-daemon)

          (not (true? (get-in profile-spec [:zram :enabled?])))
          (conj :zram-must-be-enabled)

          (not (and (= "@rootfs" (get-in profile-spec [:subvolumes :rootfs]))
                    (= "@bitecho-state" (get-in profile-spec [:subvolumes :state]))
                    (true? (get-in profile-spec [:subvolumes :state-isolated?]))))
          (conj :state-subvolume-not-isolated)

          has-compiler?
          (conj :compiler-toolchain-in-production-image))]
    {:ok? (empty? errors)
     :errors errors}))

;; =============================================================================
;; 2. P-HOST-2: On-Network Binhost & :host-target Validation
;; =============================================================================

(defn canonical-binpkg-signing-payload
  "Canonical domain-separated signing payload for a `.gpkg.tar` binhost package (`P-HOST-2`)."
  [{:keys [arch atom version filename sha256-cid signer-pubkey]}]
  ["bitecho-gentoo-binpkg-v1"
   (str/lower-case (str/trim (str (or arch "amd64"))))
   (str (or atom ""))
   (str (or version ""))
   (str (or filename ""))
   (or (schema/normalize-hex sha256-cid) "")
   (or (schema/normalize-hex signer-pubkey) "")])

(defn sign-binpkg-artifact
  "Signs a binpkg metadata map with `authority-privkey` (`P-HOST-2`)."
  [authority-privkey pkg-meta]
  (let [payload (canonical-binpkg-signing-payload pkg-meta)
        sig (crypto/sign-canonical authority-privkey payload)
        sig-hex (str/lower-case (if (string? sig) sig (basalt/bytes->hex sig)))]
    (assoc pkg-meta
           :sha256-cid (schema/normalize-hex (:sha256-cid pkg-meta))
           :signer-pubkey (schema/normalize-hex (:signer-pubkey pkg-meta))
           :signature sig-hex)))

(defn verify-binpkg-artifact
  "Fail-closed `.gpkg.tar` package verifier (`P-HOST-2`, `Rule 5`):
   Verifies SHA-256 content digest, trusted authority membership, and Ed25519 signature.
   Emits a counted `:diagnose` (`:reason :binpkg-verification-failed`) on any failure."
  [state pkg-meta pkg-bytes]
  (let [expected-cid (schema/normalize-hex (:sha256-cid pkg-meta))
        actual-cid (when (and pkg-bytes (bytes? pkg-bytes))
                     (deploy/sha256-hex pkg-bytes))
        hash-ok? (and (some? expected-cid)
                      (some? actual-cid)
                      (= expected-cid actual-cid))
        signer (schema/normalize-hex (:signer-pubkey pkg-meta))
        sig (schema/normalize-hex (:signature pkg-meta))
        trusted (set (map schema/normalize-hex (or (:trusted-deploy-authorities state)
                                                   (get-in state [:config :trusted-deploy-authorities])
                                                   [])))
        auth-ok? (and (some? signer)
                      (or (empty? trusted) (contains? trusted signer)))
        sig-ok? (boolean
                 (when (and (some? signer) (some? sig))
                   (try
                     (crypto/verify-canonical
                      (basalt/hex->bytes signer)
                      (canonical-binpkg-signing-payload pkg-meta)
                      (basalt/hex->bytes sig))
                     (catch #?(:clj Exception :cljs :default) _ false))))]
    (if (and hash-ok? auth-ok? sig-ok?)
      {:ok? true
       :cid actual-cid
       :path (binhost-package-path (:arch pkg-meta) (:filename pkg-meta))
       :state state
       :effects []}
      (let [cause (cond
                    (not hash-ok?) :binpkg-hash-mismatch
                    (not (some? sig)) :binpkg-unsigned
                    (not auth-ok?) :binpkg-untrusted-signer
                    (not sig-ok?) :binpkg-invalid-signature
                    :else :binpkg-verification-failed)
            diag {:fx/type :fx/diagnose
                  :reason :binpkg-verification-failed
                  :cause cause
                  :atom (:atom pkg-meta)
                  :filename (:filename pkg-meta)
                  :expected-cid expected-cid
                  :actual-cid actual-cid}
            st' (update-in (or state {:diagnostics {}})
                           [:diagnostics :binpkg-verification-failed]
                           (fnil inc 0))]
        {:ok? false
         :error :binpkg-verification-failed
         :cause cause
         :state st'
         :effects [diag]}))))

(defn validate-host-target
  "Validates the `:host-target` schema in `config/<network>/active.edn` (`P-HOST-2`)."
  [host-target]
  (if-not (map? host-target)
    {:ok? false :errors [:host-target-not-a-map]}
    (let [arch (str/lower-case (str/trim (str (or (:arch host-target) "amd64"))))
          errors
          (cond-> []
            (not (contains? supported-architectures arch))
            (conj :unsupported-arch)

            (not (valid-sha256-hex? (:profile-cid host-target)))
            (conj :invalid-profile-cid)

            (not (valid-sha256-hex? (:packages-manifest-cid host-target)))
            (conj :invalid-packages-manifest-cid)

            (str/blank? (str (:kernel-version host-target)))
            (conj :missing-kernel-version)

            (str/blank? (str (:jdk-version host-target)))
            (conj :missing-jdk-version)

            (str/blank? (str (:node-version host-target)))
            (conj :missing-node-version)

            (not (boolean? (:reboot-required? host-target)))
            (conj :reboot-required-must-be-boolean)

            (and (contains? host-target :system-merkle-root)
                 (some? (:system-merkle-root host-target))
                 (not (valid-sha256-hex? (:system-merkle-root host-target))))
            (conj :invalid-system-merkle-root))]
      {:ok? (empty? errors)
       :errors errors})))

(defn verify-host-target
  "Verifies `:host-target` schema and every binpkg artifact `{:meta ... :bytes ...}` (`P-HOST-2`, `Rule 5`)."
  ([state host-target]
   (verify-host-target state host-target nil))
  ([state host-target binpkg-artifacts]
   (let [schema-res (validate-host-target host-target)]
     (if-not (:ok? schema-res)
       (let [diag {:fx/type :fx/diagnose
                   :reason :invalid-host-target-schema
                   :errors (:errors schema-res)}
             st' (update-in (or state {:diagnostics {}})
                            [:diagnostics :invalid-host-target-schema]
                            (fnil inc 0))]
         {:ok? false
          :error :invalid-host-target-schema
          :errors (:errors schema-res)
          :state st'
          :effects [diag]})
       (loop [rem (vec (or binpkg-artifacts []))
              st (or state {:diagnostics {}})
              effs []]
         (if (empty? rem)
           {:ok? true
            :host-target host-target
            :state st
            :effects effs}
           (let [{pkg-meta :meta pkg-bytes :bytes} (first rem)
                 v (verify-binpkg-artifact st pkg-meta pkg-bytes)]
             (if-not (:ok? v)
               {:ok? false
                :error (:error v)
                :cause (:cause v)
                :state (:state v)
                :effects (into effs (:effects v))}
               (recur (subvec rem 1)
                      (:state v)
                      (into effs (:effects v)))))))))))

;; =============================================================================
;; 3. P-HOST-5: 3-Subtree Merkle Root-Hash Attestation
;; =============================================================================

(def merkle-layer-order
  "Canonical 3-subtree layering for system root-hash attestation (`P-HOST-5`)."
  [:os-subtree :runtime-subtree :app-subtree])

(defn- normalize-os-entry
  [e]
  {:kind :os
   :atom (str (or (:atom e) ""))
   :version (str (or (:version e) ""))
   :cid (or (schema/normalize-hex (:cid e)) "")})

(defn- normalize-runtime-entry
  [e]
  {:kind :runtime
   :name (str (or (:name e) ""))
   :version (str (or (:version e) ""))
   :cid (or (schema/normalize-hex (:cid e)) "")})

(defn- normalize-app-entry
  [e]
  {:kind :app
   :artifact (str (or (:artifact e) ""))
   :version (str (or (:version e) ""))
   :cid (or (schema/normalize-hex (:cid e)) "")})

(defn- compute-layer-subtree-root
  "Computes the RFC 6962 Merkle root over a layer's deterministically sorted entries."
  [layer-kw entries]
  (if (empty? entries)
    (deploy/sha256-hex ["bitecho-system-merkle-empty-layer-v1" (name layer-kw)])
    (data/compute-rfc6962-merkle-root
     (mapv (fn [entry] ["bitecho-system-merkle-entry-v1" (name layer-kw) entry])
           entries))))

(defn- combine-three-subtrees
  "Combines the 3 layer subtree roots into one canonical binary Merkle root:
   `left = branch(os, runtime)`, `root = branch(left, app)`."
  [os-root runtime-root app-root]
  (let [left (data/merkle-branch-hash os-root runtime-root)]
    (data/merkle-branch-hash left app-root)))

(defn validate-attestation-manifest
  "Fail-closed P-HOST-5 / F-SADV1-1 attestation manifest validator:
   Requires `(map? manifest)`, `(map? (:layers manifest))`, and non-empty sequential
   `:os-subtree`, `:runtime-subtree`, and `:app-subtree`.
   Returns `{:ok? true :manifest manifest}` or `{:ok? false :error \"invalid-manifest-missing-layers\" :missing-layers [...]}`."
  [manifest]
  (if-not (and (map? manifest) (map? (:layers manifest)))
    {:ok? false
     :error "invalid-manifest-missing-layers"
     :missing-layers [:layers]}
    (let [layers (:layers manifest)
          missing (filterv (fn [k]
                             (let [v (get layers k)]
                               (not (and (sequential? v) (seq v)))))
                           merkle-layer-order)]
      (if (seq missing)
        {:ok? false
         :error "invalid-manifest-missing-layers"
         :missing-layers missing}
        {:ok? true
         :manifest manifest}))))

(defn compute-system-merkle-root
  "Pure external-verifier recomputation (`P-HOST-5`): given a manifest containing `:layers`
   (`:os-subtree`, `:runtime-subtree`, `:app-subtree`), recomputes `:subtree-roots` and
   `:system-merkle-root` from the manifest alone."
  [manifest]
  (let [layers (:layers manifest)
        os-entries (vec (sort-by (juxt :atom :version :cid)
                                 (map normalize-os-entry (or (:os-subtree layers) []))))
        rt-entries (vec (sort-by (juxt :name :version :cid)
                                 (map normalize-runtime-entry (or (:runtime-subtree layers) []))))
        app-entries (vec (sort-by (juxt :artifact :version :cid)
                                  (map normalize-app-entry (or (:app-subtree layers) []))))
        os-root (compute-layer-subtree-root :os-subtree os-entries)
        rt-root (compute-layer-subtree-root :runtime-subtree rt-entries)
        app-root (compute-layer-subtree-root :app-subtree app-entries)
        sys-root (combine-three-subtrees os-root rt-root app-root)]
    {:subtree-roots {:os-subtree os-root
                     :runtime-subtree rt-root
                     :app-subtree app-root}
     :system-merkle-root sys-root}))

(defn build-system-merkle-manifest
  "Constructs a canonical 3-subtree Merkle attestation manifest (`P-HOST-5`)."
  [{:keys [arch stage3-cid profile-cid os-packages runtimes app-artifacts]}]
  (let [a (str/lower-case (str/trim (str (or arch "amd64"))))
        s3 (or (schema/normalize-hex stage3-cid) (deploy/sha256-hex (str "stage3-" a)))
        prof (or (schema/normalize-hex profile-cid) (deploy/sha256-hex (str "profile-" a)))
        os-entries (vec (sort-by (juxt :atom :version :cid)
                                 (into [{:kind :os :atom "gentoo/stage3-seed" :version a :cid s3}
                                        {:kind :os :atom "gentoo/profile" :version a :cid prof}]
                                       (map normalize-os-entry (or os-packages [])))))
        rt-entries (vec (sort-by (juxt :name :version :cid)
                                 (map normalize-runtime-entry (or runtimes []))))
        app-entries (vec (sort-by (juxt :artifact :version :cid)
                                  (map normalize-app-entry (or app-artifacts []))))
        base {:schema "bitecho-system-merkle-v1"
              :arch a
              :stage3-cid s3
              :profile-cid prof
              :layers {:os-subtree os-entries
                       :runtime-subtree rt-entries
                       :app-subtree app-entries}}
        computed (compute-system-merkle-root base)]
    (merge base computed)))

(defn generate-layer-proof
  "Generates a compact per-layer Merkle proof for `layer-kw` (`:os-subtree`, `:runtime-subtree`,
   or `:app-subtree`) allowing an external verifier to verify ONE layer without the full manifest (`P-HOST-5`)."
  [manifest layer-kw]
  (let [roots (or (:subtree-roots manifest)
                  (:subtree-roots (compute-system-merkle-root manifest)))
        os-root (:os-subtree roots)
        rt-root (:runtime-subtree roots)
        app-root (:app-subtree roots)
        sys-root (combine-three-subtrees os-root rt-root app-root)]
    (case layer-kw
      :os-subtree
      {:layer :os-subtree
       :layer-root os-root
       :siblings [{:side :right :hash rt-root}
                  {:side :right :hash app-root}]
       :system-merkle-root sys-root}

      :runtime-subtree
      {:layer :runtime-subtree
       :layer-root rt-root
       :siblings [{:side :left :hash os-root}
                  {:side :right :hash app-root}]
       :system-merkle-root sys-root}

      :app-subtree
      {:layer :app-subtree
       :layer-root app-root
       :siblings [{:side :left :hash (data/merkle-branch-hash os-root rt-root)}]
       :system-merkle-root sys-root}

      nil)))

(defn verify-layer-proof
  "Verifies a per-layer Merkle inclusion proof against `expected-root` (`P-HOST-5`)."
  [proof expected-root]
  (if-not (and (map? proof) (valid-sha256-hex? (:layer-root proof)) (valid-sha256-hex? expected-root))
    {:valid? false :error :malformed-layer-proof}
    (let [computed (reduce (fn [acc {:keys [side hash]}]
                             (if (= side :left)
                               (data/merkle-branch-hash hash acc)
                               (data/merkle-branch-hash acc hash)))
                           (schema/normalize-hex (:layer-root proof))
                           (or (:siblings proof) []))
          norm-exp (schema/normalize-hex expected-root)]
      {:valid? (= computed norm-exp)
       :layer (:layer proof)
       :computed-root computed
       :expected-root norm-exp})))

(defn localize-merkle-divergence
  "Compares `expected-manifest` and `actual-manifest` and localizes any root mismatch to the
   exact divergent subtree(s) (`:os-subtree`, `:runtime-subtree`, `:app-subtree`) (`P-HOST-5`)."
  [expected-manifest actual-manifest]
  (let [exp-comp (compute-system-merkle-root expected-manifest)
        act-comp (compute-system-merkle-root actual-manifest)
        exp-roots (:subtree-roots exp-comp)
        act-roots (:subtree-roots act-comp)
        divergent (filterv (fn [layer-kw]
                             (not= (get exp-roots layer-kw)
                                   (get act-roots layer-kw)))
                           merkle-layer-order)
        match? (and (= (:system-merkle-root exp-comp) (:system-merkle-root act-comp))
                    (empty? divergent))]
    {:match? match?
     :expected-root (:system-merkle-root exp-comp)
     :actual-root (:system-merkle-root act-comp)
     :divergent-subtrees divergent}))

(defn verify-reproducible-builds
  "Verifies two independent P-HOST-1 builds from pinned inputs produce identical subtree hashes (`P-HOST-1`, `P-HOST-5`).
   Emits a counted `:diagnose` (`:reason :non-reproducible-image-build`) if any subtree diverges."
  [build-a-manifest build-b-manifest]
  (let [div (localize-merkle-divergence build-a-manifest build-b-manifest)]
    (if (:match? div)
      {:reproducible? true
       :system-merkle-root (:expected-root div)
       :divergent-subtrees []
       :effects []}
      {:reproducible? false
       :expected-root (:expected-root div)
       :actual-root (:actual-root div)
       :divergent-subtrees (:divergent-subtrees div)
       :effects [{:fx/type :fx/diagnose
                  :reason :non-reproducible-image-build
                  :divergent-subtrees (:divergent-subtrees div)}]})))

;; =============================================================================
;; 4. P-HOST-3 & P-HOST-4: Host Rollback & kexec Transition Reducers
;; =============================================================================

(defn- host-audit-fx [audit-res]
  {:fx/type :fx/emit :op :audit-record :record (:record audit-res)})

(defn init-host-state
  "Initializes single-authority generation-tagged host lifecycle state (`Rule 4`)."
  [{:keys [node-id arch os-id kernel-version pubkey balance epoch ips
           bootstrap-descriptors home-sets rootfs-snapshot state-subvolume kexec-budget-ms]}]
  {:node-id (keyword (or node-id :ns3))
   :arch (str/lower-case (str (or arch "amd64")))
   :os-id (str (or os-id "gentoo"))
   :kernel-version (str (or kernel-version "6.1.0-56"))
   :pubkey pubkey
   :balance (long (or balance 0))
   :state-epoch (long (or epoch 0))
   :ips (or ips {})
   :bootstrap-descriptors (vec (or bootstrap-descriptors []))
   :home-sets (set (or home-sets #{}))
   :phase :steady
   :generation 1
   :active-rootfs-snapshot (or rootfs-snapshot "rootfs-baseline")
   :pre-update-rootfs-snapshot (or rootfs-snapshot "rootfs-baseline")
   :state-subvolume (or state-subvolume "@bitecho-state")
   :kexec-budget-ms (long (or kexec-budget-ms 10000))
   :kexec-consecutive-failures 0
   :stage-gate-tripped? false
   :dropped 0
   :last-error nil
   :diagnostics {}
   :audit-trail []})

(defn reduce-host-update
  "Pure host update & rollback reducer (`P-HOST-3`, `P-HOST-4`, `Rule 4`, `Rule 5`):
   `(reduce-host-update host-state event) -> [new-host-state effects]`.
   Restoring `@rootfs` NEVER rolls back `@bitecho-state` or node identity."
  [host-state event]
  (let [cur-gen (long (:generation host-state 1))
        ev-gen (:generation event)
        ep (long (or (:epoch event) (:state-epoch host-state) 0))]
    (if (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:fx/type :fx/diagnose
                  :reason :stale-generation-callback
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}
            st' (-> host-state
                    (update :dropped (fnil inc 0))
                    (fx/record-diag :stale-generation-callback))]
        [st' [diag]])
      (case (:type event)
        :take-rootfs-snapshot
        (let [snap-id (str (or (:snapshot-id event) (str "rootfs-snap-ep-" ep)))
              st' (assoc host-state
                         :pre-update-rootfs-snapshot snap-id
                         :active-rootfs-snapshot snap-id)]
          [st' [{:fx/type :fx/host :op :create-btrfs-snapshot
                 :subvolume "@rootfs"
                 :snapshot-id snap-id
                 :state-subvolume (:state-subvolume host-state)}]])

        :apply-host-update
        (let [st' (assoc host-state
                         :phase :updating
                         :pending-packages-cid (:target-packages-cid event))]
          [st' [{:fx/type :fx/host :op :apply-binpkgs
                 :packages-cid (:target-packages-cid event)}]])

        (:gate-failed :host-update-failed)
        (let [snap-id (:pre-update-rootfs-snapshot host-state)
              reason (or (:reason event) :host-update-failed)
              audit-res (deploy/append-audit-record
                         host-state
                         {:epoch ep
                          :event-type :host-rolled-back
                          :payload {:node-id (:node-id host-state)
                                    :restored-snapshot snap-id
                                    :state-subvolume-untouched? true
                                    :reason reason}})
              diag {:fx/type :fx/diagnose
                    :reason :host-update-rolled-back
                    :cause reason
                    :restored-snapshot snap-id}
              st' (-> (:state audit-res)
                      (assoc :phase :rolled-back
                             :active-rootfs-snapshot snap-id
                             :last-error reason)
                      (dissoc :pending-packages-cid)
                      (update :generation inc)
                      (fx/record-diag :host-update-rolled-back))]
          [st' [{:fx/type :fx/host :op :restore-rootfs-snapshot
                 :snapshot-id snap-id
                 :rollback-state-subvolume? false}
                diag
                (host-audit-fx audit-res)]])

        :stage3-pivot-abort
        (let [snap-id (or (:pre-migration-snapshot event)
                          (:pre-update-rootfs-snapshot host-state))
              reason (or (:reason event) :stage3-pivot-abort)
              audit-res (deploy/append-audit-record
                         host-state
                         {:epoch ep
                          :event-type :stage3-pivot-aborted
                          :payload {:node-id (:node-id host-state)
                                    :restored-snapshot snap-id
                                    :os-id (:os-id host-state)
                                    :state-subvolume-untouched? true
                                    :reason reason}})
              diag {:fx/type :fx/diagnose
                    :reason :stage3-pivot-aborted-rollback
                    :cause reason
                    :restored-snapshot snap-id}
              st' (-> (:state audit-res)
                      (assoc :phase :rolled-back
                             :active-rootfs-snapshot snap-id
                             :last-error reason)
                      (update :generation inc)
                      (fx/record-diag :stage3-pivot-aborted-rollback))]
          [st' [{:fx/type :fx/host :op :restore-pre-migration-snapshot
                 :snapshot-id snap-id
                 :rollback-state-subvolume? false}
                diag
                (host-audit-fx audit-res)]])

        :stage3-live-migrate
        (let [target-os (str (or (:target-os event) "gentoo-2.18-hardened-openrc"))
              audit-res (deploy/append-audit-record
                         host-state
                         {:epoch ep
                          :event-type :stage3-live-migrated
                          :payload {:node-id (:node-id host-state)
                                    :from-os (:os-id host-state)
                                    :to-os target-os
                                    :stage3-cid (:stage3-cid event)
                                    :peak-ram-mib (:peak-ram-mib event)
                                    :peak-disk-mib (:peak-disk-mib event)
                                    :reboot-downtime-s (:reboot-downtime-s event)
                                    :pubkey (:pubkey host-state)
                                    :state-epoch (:state-epoch host-state)}})
              st' (-> (:state audit-res)
                      (assoc :os-id target-os
                             :phase :steady
                             :last-error nil)
                      (update :generation inc))]
          [st' [(host-audit-fx audit-res)]])

        [host-state []]))))

(defn reduce-kexec-update
  "Pure `kexec` kernel update transition reducer (`P-HOST-4`, `Rule 5`):
   `(reduce-kexec-update host-state event) -> [new-host-state effects]`.
   - When `:reboot-required? true` and `:kexec-ok? true` within `:kexec-budget-ms`, completes via `:kexec-reboot`.
   - On failure or budget overrun, falls back to `:cold-reboot`, emits counted `:diagnose`,
     and trips the stage gate on 2 consecutive failures."
  [host-state {:keys [epoch kernel-version reboot-required? kexec-ok? downtime-ms]}]
  (let [ep (long (or epoch (:state-epoch host-state) 0))
        budget (long (:kexec-budget-ms host-state 10000))
        dt (long (or downtime-ms 0))]
    (if-not reboot-required?
      [(assoc host-state :kernel-version (or kernel-version (:kernel-version host-state)))
       []]
      (if (and (true? kexec-ok?) (<= dt budget))
        (let [audit-res (deploy/append-audit-record
                         host-state
                         {:epoch ep
                          :event-type :host-kexec-completed
                          :payload {:node-id (:node-id host-state)
                                    :kernel-version kernel-version
                                    :downtime-ms dt
                                    :budget-ms budget}})
              st' (assoc (:state audit-res)
                         :kernel-version kernel-version
                         :kexec-consecutive-failures 0
                         :stage-gate-tripped? false
                         :phase :steady
                         :last-error nil)]
          [st' [{:fx/type :fx/host :op :kexec-reboot
                 :kernel-version kernel-version
                 :downtime-ms dt}
                (host-audit-fx audit-res)]])
        (let [fails (inc (long (:kexec-consecutive-failures host-state 0)))
              tripped? (>= fails 2)
              fallback-diag {:fx/type :fx/diagnose
                             :reason :kexec-fallback-cold-reboot
                             :kernel-version kernel-version
                             :downtime-ms dt
                             :budget-ms budget
                             :consecutive-failures fails}
              gate-diag (when tripped?
                          {:fx/type :fx/diagnose
                           :reason :kexec-consecutive-failures-gate-tripped
                           :consecutive-failures fails})
              audit-res (deploy/append-audit-record
                         host-state
                         {:epoch ep
                          :event-type (if tripped? :kexec-gate-tripped :kexec-fallback-cold-reboot)
                          :payload {:node-id (:node-id host-state)
                                    :kernel-version kernel-version
                                    :downtime-ms dt
                                    :consecutive-failures fails
                                    :stage-gate-tripped? tripped?}})
              st' (-> (:state audit-res)
                      (assoc :kexec-consecutive-failures fails
                             :stage-gate-tripped? tripped?
                             :phase (if tripped? :gate-tripped :steady)
                             :last-error (if tripped?
                                           :kexec-consecutive-failures-gate-tripped
                                           :kexec-fallback-cold-reboot))
                      (fx/record-diag :kexec-fallback-cold-reboot)
                      (cond-> tripped?
                        (fx/record-diag :kexec-consecutive-failures-gate-tripped)))]
          [st' (cond-> [{:fx/type :fx/host :op :cold-reboot :kernel-version kernel-version}
                        fallback-diag]
                 gate-diag (conj gate-diag)
                 true (conj (host-audit-fx audit-res)))])))))

;; =============================================================================
;; 5. P-HOST-6: Unified Dynamic Rolling Upgrade Pure Reducer
;; =============================================================================

(defn init-unified-watcher-state
  "Initializes the single-authority generation-tagged unified pointer watcher state (`P-HOST-6`, `Rule 4`)."
  [{:keys [node-id stage arch current-pointer current-host-target current-code-cid
           current-merkle-root rootfs-snapshot state-subvolume trusted-deploy-authorities
           ratified-bip-cids]}]
  (let [lkg {:pointer current-pointer
             :host-target current-host-target
             :code-cid (schema/normalize-hex current-code-cid)
             :merkle-root (schema/normalize-hex current-merkle-root)
             :rootfs-snapshot (or rootfs-snapshot "rootfs-lkg")}]
    {:node-id (keyword (or node-id :ns3))
     :stage (keyword (or stage :canary))
     :arch (str/lower-case (str (or arch "amd64")))
     :phase :watching
     :generation 1
     :active-config-seq (long (or (:seq current-pointer) 0))
     :current-pointer current-pointer
     :current-host-target current-host-target
     :current-code-cid (schema/normalize-hex current-code-cid)
     :current-merkle-root (schema/normalize-hex current-merkle-root)
     :rootfs-snapshot (or rootfs-snapshot "rootfs-lkg")
     :state-subvolume (or state-subvolume "@bitecho-state")
     :last-known-good lkg
     :pending-rollout nil
     :trusted-deploy-authorities (set (map schema/normalize-hex (or trusted-deploy-authorities #{})))
     :ratified-bip-cids (set (map schema/normalize-hex (or ratified-bip-cids #{})))
     :dropped 0
     :last-error nil
     :diagnostics {}
     :audit-trail []}))

(defn verify-unified-pointer-advance
  "Fail-closed verifier for a unified P-HOST-6 pointer advance carrying BOTH `:host-target`
   and full-node `:code-target-cid`. Verifies pointer signature/seq, `:host-target` + binpkg
   signatures/hashes, full-node bundle SHA-256, and optional `:system-merkle-root` manifest match."
  [watcher-state pointer-map {:keys [binpkg-artifacts code-artifact-bytes expected-manifest]}]
  (let [ptr-check (state-root/verify-config-pointer watcher-state pointer-map)]
    (if-not (:ok? ptr-check)
      {:ok? false :cause (:error ptr-check)}
      (let [ptr (:pointer ptr-check)
            host-target (:host-target pointer-map)
            host-check (verify-host-target watcher-state host-target binpkg-artifacts)]
        (if-not (:ok? host-check)
          {:ok? false :cause (or (:cause host-check) (:error host-check))}
          (let [expected-code-cid (schema/normalize-hex (:code-target-cid ptr))
                actual-code-cid (when (and code-artifact-bytes (bytes? code-artifact-bytes))
                                  (deploy/sha256-hex code-artifact-bytes))
                code-ok? (and (some? expected-code-cid)
                              (some? actual-code-cid)
                              (= expected-code-cid actual-code-cid))
                expected-root (schema/normalize-hex (or (:system-merkle-root pointer-map)
                                                        (:system-merkle-root host-target)))
                manifest-ok? (if (and expected-manifest expected-root)
                               (= expected-root (:system-merkle-root (compute-system-merkle-root expected-manifest)))
                               true)]
            (cond
              (not code-ok?)
              {:ok? false :cause :code-artifact-hash-mismatch}

              (not manifest-ok?)
              {:ok? false :cause :system-merkle-root-mismatch}

              :else
              {:ok? true
               :pointer ptr
               :host-target host-target
               :code-cid expected-code-cid
               :merkle-root expected-root})))))))

(defn- execute-combined-rollback
  [watcher-state ep cause restore-node-bundle?]
  (let [lkg (:last-known-good watcher-state)
        snap-id (:rootfs-snapshot lkg)
        audit-res (deploy/append-audit-record
                   watcher-state
                   {:epoch ep
                    :event-type :unified-rollout-rolled-back
                    :payload {:node-id (:node-id watcher-state)
                              :stage (:stage watcher-state)
                              :cause cause
                              :reverted-pointer-seq (:seq (:pointer lkg))
                              :last-known-good-code-cid (:code-cid lkg)
                              :last-known-good-merkle-root (:merkle-root lkg)
                              :restored-rootfs-snapshot snap-id
                              :state-subvolume-untouched? true}})
        diag {:fx/type :fx/diagnose
              :reason :unified-rollout-combined-rollback
              :cause cause
              :node-id (:node-id watcher-state)
              :stage (:stage watcher-state)
              :restored-rootfs-snapshot snap-id}
        st' (-> (:state audit-res)
                (assoc :phase :rolled-back
                       :current-pointer (:pointer lkg)
                       :current-host-target (:host-target lkg)
                       :current-code-cid (:code-cid lkg)
                       :current-merkle-root (:merkle-root lkg)
                       :active-config-seq (long (or (:seq (:pointer lkg)) 0))
                       :rootfs-snapshot snap-id
                       :pending-rollout nil
                       :last-error cause)
                (update :generation inc)
                (fx/record-diag :unified-rollout-combined-rollback))
        effs (cond-> [{:fx/type :fx/host :op :revert-config-pointer :pointer (:pointer lkg)}
                      {:fx/type :fx/host :op :restore-rootfs-snapshot
                       :snapshot-id snap-id
                       :rollback-state-subvolume? false}]
               restore-node-bundle?
               (conj {:fx/type :fx/host :op :restore-lkg-node-bundle :code-cid (:code-cid lkg)})
               true
               (conj diag (host-audit-fx audit-res)))]
    [st' effs]))

(defn reduce-unified-rollout-tick
  "Pure unified dynamic rolling upgrade reducer (`P-HOST-6`, `Rule 4`, `Rule 5`):
   `(reduce-unified-rollout-tick watcher-state event) -> [new-state effects]`.
   Executes a single config-pointer advance in strict **host-then-node** order; any verification
   failure refuses the advance, and any execution failure in EITHER layer triggers an atomic
   combined mechanical rollback leaving host + node consistent on `:last-known-good` while
   never rolling back `@bitecho-state`."
  [watcher-state event]
  (let [cur-gen (long (:generation watcher-state 1))
        ev-gen (:generation event)
        ep (long (or (:epoch event) 0))]
    (if (and (some? ev-gen) (< (long ev-gen) cur-gen))
      (let [diag {:fx/type :fx/diagnose
                  :reason :stale-generation-callback
                  :event-generation (long ev-gen)
                  :current-generation cur-gen}
            st' (-> watcher-state
                    (update :dropped (fnil inc 0))
                    (fx/record-diag :stale-generation-callback))]
        [st' [diag]])
      (case (:type event)
        :pointer-advance
        (let [v (verify-unified-pointer-advance
                 watcher-state
                 (:pointer event)
                 {:binpkg-artifacts (:binpkg-artifacts event)
                  :code-artifact-bytes (:code-artifact-bytes event)
                  :expected-manifest (:expected-manifest event)})]
          (if-not (:ok? v)
            (let [diag {:fx/type :fx/diagnose
                        :reason :unified-pointer-verification-failed
                        :cause (:cause v)
                        :node-id (:node-id watcher-state)}
                  audit-res (deploy/append-audit-record
                             watcher-state
                             {:epoch ep
                              :event-type :unified-pointer-rejected
                              :payload {:node-id (:node-id watcher-state)
                                        :cause (:cause v)}})
                  st' (-> (:state audit-res)
                          (assoc :last-error (:cause v))
                          (fx/record-diag :unified-pointer-verification-failed))]
              [st' [diag (host-audit-fx audit-res)]])
            (let [snap-id (str "rootfs-pre-seq-" (:seq (:pointer v)))
                  lkg (assoc (:last-known-good watcher-state) :rootfs-snapshot snap-id)
                  pending {:pointer (:pointer v)
                           :host-target (:host-target v)
                           :code-cid (:code-cid v)
                           :merkle-root (:merkle-root v)
                           :pre-update-snapshot snap-id}
                  st' (assoc watcher-state
                             :phase :applying-host
                             :last-known-good lkg
                             :pending-rollout pending)]
              [st' [{:fx/type :fx/host :op :take-rootfs-snapshot
                     :subvolume "@rootfs"
                     :snapshot-id snap-id
                     :state-subvolume (:state-subvolume watcher-state)}
                    {:fx/type :fx/host :op :apply-host-binpkgs
                     :host-target (:host-target v)
                     :binhost-channel (binhost-channel-path (:arch watcher-state))}]])))

        :host-layer-applied
        (let [pending (:pending-rollout watcher-state)
              expected-root (:merkle-root pending)
              actual-root (schema/normalize-hex (:actual-merkle-root event))
              root-ok? (or (nil? expected-root) (nil? actual-root) (= expected-root actual-root))]
          (if (and (true? (:ok? event)) root-ok? (some? pending))
            (let [reboot? (true? (get-in pending [:host-target :reboot-required?]))
                  st' (assoc watcher-state
                             :phase :applying-node
                             :current-host-target (:host-target pending))]
              [st' [{:fx/type :fx/host :op :swap-full-node-bundle
                     :code-cid (:code-cid pending)}
                    (if reboot?
                      {:fx/type :fx/host :op :kexec-reboot
                       :kernel-version (get-in pending [:host-target :kernel-version])}
                      {:fx/type :fx/host :op :exit-75-respawn
                       :node-id (:node-id watcher-state)})]])
            (execute-combined-rollback
             watcher-state
             ep
             (or (:error event) (when-not root-ok? :post-host-merkle-root-mismatch) :host-layer-apply-failed)
             false)))

        :node-layer-applied
        (let [pending (:pending-rollout watcher-state)
              expected-seq (long (or (get-in pending [:pointer :seq]) -1))
              att-seq (long (or (:attested-pointer-seq event) expected-seq))
              expected-root (:merkle-root pending)
              att-root (schema/normalize-hex (or (:attested-merkle-root event) expected-root))
              attest-ok? (and (= expected-seq att-seq)
                              (or (nil? expected-root) (= expected-root att-root)))]
          (if (and (true? (:ok? event)) attest-ok? (some? pending))
            (let [new-lkg {:pointer (:pointer pending)
                           :host-target (:host-target pending)
                           :code-cid (:code-cid pending)
                           :merkle-root (:merkle-root pending)
                           :rootfs-snapshot (str "rootfs-seq-" expected-seq)}
                  audit-res (deploy/append-audit-record
                             watcher-state
                             {:epoch ep
                              :event-type :unified-rollout-applied
                              :payload {:node-id (:node-id watcher-state)
                                        :stage (:stage watcher-state)
                                        :pointer-seq expected-seq
                                        :code-cid (:code-cid pending)
                                        :packages-manifest-cid (get-in pending [:host-target :packages-manifest-cid])
                                        :system-merkle-root (:merkle-root pending)}})
                  st' (assoc (:state audit-res)
                             :phase :watching
                             :active-config-seq expected-seq
                             :current-pointer (:pointer pending)
                             :current-host-target (:host-target pending)
                             :current-code-cid (:code-cid pending)
                             :current-merkle-root (:merkle-root pending)
                             :rootfs-snapshot (:rootfs-snapshot new-lkg)
                             :last-known-good new-lkg
                             :pending-rollout nil
                             :last-error nil)]
              [st' [(host-audit-fx audit-res)]])
            (execute-combined-rollback
             watcher-state
             ep
             (or (:error event) (when-not attest-ok? :post-node-attestation-mismatch) :node-layer-apply-failed)
             true)))

        [watcher-state []]))))

#?(:cljs
   (do
     (def node-fs "Internal helper." (js/require "node:fs"))

     (def node-fsp "Internal helper." (.-promises node-fs))

     (def node-path "Internal helper." (js/require "node:path"))

     (def node-http "Internal helper." (js/require "node:http"))

     (def node-https "Internal helper." (js/require "node:https"))

     (def node-tls "Internal helper." (js/require "node:tls"))

     (def node-net "Internal helper." (js/require "node:net"))

     (def node-dgram "Internal helper." (js/require "node:dgram"))

     (def node-crypto "Internal helper." (js/require "node:crypto"))

     (defonce ^{:doc "Internal helper."} runtime-metrics-atom (atom (status-core/init-full-node-runtime-metrics
                                                                     {:status-rate-limiter (incident/init-status-rate-limiter)
                                                                      :scratch-guard (state-root/init-scratch-buffer-guard)
                                                                      :obs-router (obs/init-sink-router {:node-id "full-node"})
                                                                      :defense-state (defense/init-defense-state
                                                                                      {:cookie-secret (.toString (.randomBytes node-crypto 32) "hex")})
                                                                      :peer-replication-queue (core-infra/init-peer-replication-queue)
                                                                      :cold-blob-write-queue (core-infra/init-cold-blob-write-queue)
                                                                      :default-storage-metering (transport-rpc/init-storage-metering-state)
                                                                      :payment-ledger (pipeline/init-pipeline-state)})))

     (defonce ^{:doc "Internal helper."} snapshot-scratch-writer (fressian/make-reusable-writer 65536))

     (def ^:private node-zlib (js/require "node:zlib"))

     (defn- make-peer-agent [mod cfg]
       (let [AgentCtor (.-Agent ^js mod)]
         (new AgentCtor #js {:keepAlive (:keep-alive? cfg)
                             :maxSockets (:max-sockets cfg)
                             :maxFreeSockets (:max-free-sockets cfg)
                             :timeout (:timeout-ms cfg)})))

     (def peer-http-agent
       "BIP-027 S6.4: Dedicated bounded outbound `http.Agent` for peer heartbeats & control plane."
       (make-peer-agent node-http core-infra/default-peer-http-agent-config))

     (def peer-replication-http-agent
       "BUG-BIP044-EAGER-REPLICATION-BACKPRESSURE: Dedicated bounded outbound `http.Agent`
        (`maxSockets: 2`) for bulk peer artifact replication, strictly isolated from `peer-http-agent`
        so 1 MiB blob replication can never starve peer heartbeats."
       (make-peer-agent node-http core-infra/default-peer-replication-http-agent-config))

     (def ^:private peer-https-agent
       "BIP-028 Phase 1: Dedicated bounded outbound `https.Agent` (replaces unbounded `https.globalAgent`)."
       (make-peer-agent node-https core-infra/default-peer-http-agent-config))

     (defn root-path-cursor
       "Non-nil `IDeref`/`IReset`/`ISwap` single-authority cursor backed by `(get-in @root path)` (zero extra atoms)."
       ([path-or-k]
        (root-path-cursor runtime-metrics-atom path-or-k))
       ([root path-or-k]
        (id-shared/make-atom-cursor root (if (vector? path-or-k) path-or-k [path-or-k]))))

     (def default-payment-ledger-atom "Internal helper." (root-path-cursor [:payment-ledger]))

     (def inc0 "Internal helper." (fnil inc 0))

     (defn inc-diag!
       "Internal helper."
       ([k] (inc-diag! runtime-metrics-atom k))
       ([a k] (when a (swap! a fx/record-diag k))))

     (defn read-method? "Internal helper." [m] (contains? #{"GET" "HEAD"} m))

     (defn err-or "Internal helper." [m d] (or (:error m) d))

     (defn a-get "Internal helper." [a & ks] (get-in @a ks))

     (defn fail-cb! "Internal helper." [cb err] (cb {:ok? false :error err}))

     (def try-nil "Internal helper." (fn [f] (try (f) (catch :default _ nil))))

     (defn safe-close! "Internal helper." [x] (try (.close x) (catch :default _ nil)))

     (def safe-close-dc! "Internal helper." (fn [x] (try (api/close! x) (catch :default _ nil))))

     (defn safe-destroy! "Internal helper." [x] (try (.destroy x) (catch :default _ nil)))

     (defn gget "Internal helper." [o k] (when o (gobj/get o k)))

     (defn apply-pre-auth-cookie-config!
       "Internal helper."
       [cfg]
       (let [secret (get-in @runtime-metrics-atom [:defense-state :policy :cookie-secret])
             ck-pol (incident/resolve-server-pre-auth-cookie-policy cfg secret)]
         (when-not (:ok? ck-pol)
           (throw (ex-info (str "Invalid pre-auth cookie policy: " (name (err-or ck-pol :invalid-pre-auth-cookie-policy))) ck-pol)))
         (swap! runtime-metrics-atom update :defense-state incident/apply-pre-auth-cookie-policy-to-defense-state ck-pol)))

     (defn init-cursor!
       "Initializes `path-or-k` inside single-authority `root` with `init-val` and returns a cursor lens (zero extra atoms)."
       [root path-or-k init-val]
       (id-shared/init-atom-cursor! root (if (vector? path-or-k) path-or-k [path-or-k]) init-val))

     (defn swap-prev!
       "Single-threaded Node.js swap returning the previous value before applying `(apply swap! cell f args)`.
        Works uniformly on atoms, single-authority `root-path-cursor` lenses, and `make-io-cell` cells."
       [cell f & args]
       (let [prev @cell]
         (apply swap! cell f args)
         prev))

     (defn root-key-cursor
       "Non-nil `IDeref`/`IReset`/`ISwap` cursor backed by `(get @runtime-metrics-atom k)` (zero extra atoms)."
       [k]
       (root-path-cursor [k]))

     (defn subnet-st "Internal helper." [rt] @(:subnet-atom rt))

     (defn- pos-parsed? [parsed] (and (not (js/isNaN parsed)) (> (long parsed) 0)))

     (defn cb-not-found! "Internal helper." [cb] (fail-cb! cb :not-found))

     (defn running-bundle-sha256
       "Computes and caches the SHA-256 hex digest of the currently executing Node.js bundle once."
       []
       (or (:running-bundle-sha256 @runtime-metrics-atom)
           (let [sha (try
                       (let [fp (when (exists? js/__filename) js/__filename)]
                         (when (and fp (.existsSync node-fs fp))
                           (let [h (.createHash node-crypto "sha256")]
                             (.update h (.readFileSync node-fs fp))
                             (.digest h "hex"))))
                       (catch :default _ nil))]
             (:running-bundle-sha256
              (swap! runtime-metrics-atom
                     status-core/transition-full-node-runtime-metrics
                     {:type :cache-bundle-sha256 :sha256 (or sha "unknown")})))))

     (defn start-event-loop-lag-sampler!
       "Starts a lightweight 1s event-loop lag probe (bounded to last 60 samples) with BIP-025 §5.3 threshold diagnostics."
       []
       (when-not (:loop-sampler-started? @runtime-metrics-atom)
         (swap! runtime-metrics-atom assoc
                :loop-sampler-started? true
                :loop-sampler-expected-ms (+ (.now js/Date) 1000))
         (let [warn-ms (schema/long0 (some-> (aget (.-env js/process) "BITECHO_EVENT_LOOP_LAG_WARN_MS") js/parseInt) (:event-loop-lag-ms status-core/default-latency-thresholds))
               iv (js/setInterval
                   (fn []
                     (let [now (.now js/Date)]
                       (swap! runtime-metrics-atom
                              (fn [m]
                                (let [lag (max 0 (- now (or (:loop-sampler-expected-ms m) now)))
                                      prev-samples (:loop-lag-samples m)
                                      [next-ring effs] (status-core/record-latency-sample
                                                        prev-samples
                                                        lag
                                                        {:max-samples status-core/default-latency-ring-max
                                                         :warn-ms warn-ms
                                                         :diag-reason :event-loop-lag-high})
                                      prev-tier (or (get-in m [:defense-state :pressure-state]) :nominal)
                                      fd-util (double (or (get-in m [:os-telemetry :fd_utilization_pct]) 0.0))
                                      eff-lag (defense/effective-sustained-lag-ms
                                               prev-samples lag prev-tier)]
                                  (-> m
                                      (assoc :loop-sampler-expected-ms (+ now 1000)
                                             :loop-lag-samples next-ring)
                                      (cond-> (seq effs) (fx/record-diag :event-loop-lag-high))
                                      (update :defense-state
                                              (fn [dst]
                                                (first (defense/update-adaptive-pressure
                                                        dst {:event-loop-lag-ms eff-lag
                                                             :fd-utilization-pct fd-util
                                                             :now-ms now}))))))))))
                   1000)]
           (when (.-unref iv) (.unref iv)))))

     (defn sample-v8-heap-headroom-pct
       "Returns remaining V8 heap headroom as a percentage [0.0..100.0] of heap_size_limit."
       []
       (try
         (let [v8 (js/require "v8")
               stats (.getHeapStatistics v8)
               used (double (.-used_heap_size stats))
               limit (double (.-heap_size_limit stats))]
           (if (pos? limit)
             (/ (Math/round (* 1000.0 (max 0.0 (* 100.0 (- 1.0 (/ used limit)))))) 1000.0)
             0.0))
         (catch :default _ 0.0)))

     (defn record-heap-sample!
       "Internal helper."
       [now-ms heap-used]
       (let [updated (swap! runtime-metrics-atom update :heap-samples
                            (fn [v]
                              (let [v' (conj (vec (or v [])) {:ts-ms now-ms :heap-used heap-used})]
                                (if (> (count v') 10) (subvec v' (- (count v') 10)) v'))))]
         (obs/compute-heap-slope-bytes-per-min (:heap-samples updated))))

     (defn sample-node-runtime-telemetry!
       "P-OBS-5 / F-SOAK-1 runtime telemetry hook: samples process RSS/heap, event-loop lag, and
        poll-route counts into the P-OBS-2 sink router without blocking the request path."
       [node-id active-waiters]
       (try
         (let [now-ms (.now js/Date)
               poll-t (:poll-telemetry @runtime-metrics-atom)
               last-ms (:last-sample-ms poll-t 0)]
           (when (>= (- now-ms last-ms) 15000)
             (let [mem (.memoryUsage js/process)
                   rt-rec (obs/collect-nodejs-runtime
                           {:node-id node-id
                            :rss-bytes (.-rss mem)
                            :heap-used-bytes (.-heapUsed mem)
                            :heap-total-bytes (.-heapTotal mem)
                            :external-bytes (.-external mem)
                            :event-loop-lag-ms 0.0})
                   relay-rec (obs/collect-relay-metric
                              {:node-id node-id
                               :poll-queue-depth (long (:poll-count poll-t 0))
                               :active-waiters (schema/long0 active-waiters)
                               :dropped (long (get-in @runtime-metrics-atom [:obs-router :dropped] 0))})]
               (swap! runtime-metrics-atom
                      (fn [rm]
                        (-> rm
                            (status-core/transition-full-node-runtime-metrics
                             {:type :poll-sample :now-ms now-ms :heap-used (.-heapUsed mem)})
                            (update :obs-router
                                    (fn [r]
                                      (first (obs/route-records r [rt-rec relay-rec] {:disk {:ok? true} :network {:ok? true}}))))))))))
         (catch :default _ nil)))

     (defn sample-v8-max-old-space-mb
       "BIP-027 S5: Returns effective V8 heap_size_limit in MiB from `v8.getHeapStatistics()`."
       []
       (try
         (let [v8 (js/require "v8")
               stats (.getHeapStatistics v8)
               limit (double (.-heap_size_limit stats))]
           (when (pos? limit)
             (js/Math.round (/ limit 1048576.0))))
         (catch :default _ nil)))

     (defn sample-v8-heap-space-statistics
       "BIP-028 Phase 3 (Layer 2 Telemetry): Returns Closure `:advanced`-safe V8 heap space
        statistics from `v8.getHeapSpaceStatistics()`."
       []
       (id-shared/sample-v8-heap-spaces (try-nil #(js/require "v8")) false))

     (defn apply-server-hardening!
       "BIP-027 S3: Closure `:advanced`-safe shared server hardening helper applied to ALL 6
        `createServer` listeners (`:http`, `:https`, `:validator-http`, `:diag-http`,
        `:tcp-passthrough`, `:tcp-smtp`)."
       [^js srv kind opts]
       (when srv
         (let [cfg (core-infra/server-hardening-config kind opts)]
           (gobj/set srv "maxConnections" (:max-connections cfg))
           (when-let [ka (:keep-alive-timeout-ms cfg)]
             (gobj/set srv "keepAliveTimeout" ka))
           (when-let [hdr (:headers-timeout-ms cfg)]
             (gobj/set srv "headersTimeout" hdr))
           (when-let [req (:request-timeout-ms cfg)]
             (gobj/set srv "requestTimeout" req))))
       srv)

     (defn kp->pk-hex "Internal helper." [kp]
       (let [pub (or (:public-key kp) (:public kp))]
         (if (string? pub) pub (basalt/bytes->hex pub))))

     (defn kp->sk "Internal helper." [kp]
       (or (:private-key kp) (:private kp)))

     (defn buf->u8 "Internal helper." ^js [buf]
       (if (instance? js/Uint8Array buf)
         (crypto/compact-u8 buf)
         (crypto/compact-u8 (.from js/Buffer buf))))

     (defn u8->buf "Internal helper." ^js [u8]
       (if (.isBuffer js/Buffer u8)
         u8
         (.from js/Buffer (.-buffer u8) (.-byteOffset u8) (.-byteLength u8))))

     (defn- sha256-buf-hex [buf]
       (-> (.createHash node-crypto "sha256")
           (.update buf)
           (.digest "hex")))

     (defn log-diagnostic!
       "Internal helper."
       [diag]
       (try
         (let [now-ms (.now js/Date)
               {:keys [emit? diag-out]}
               (kernel-exec/swap-transition!
                runtime-metrics-atom
                (fn [rtm]
                  (let [[sm' dec] (defense/sample-banned-source-log
                                   (:banned-log-sampler rtm)
                                   (assoc (if (map? diag) diag {:detail (str diag)}) :now-ms now-ms))]
                    [(assoc rtm :banned-log-sampler sm') dec])))]
           (when emit?
             (.write (.-stderr js/process)
                     (str (js/JSON.stringify (clj->js (status-core/sanitize-log-payload (assoc diag-out :ts now-ms)))) "\n"))))
         (catch :default _ nil)))

     (def apply-shell-event!
       "Internal helper."
       (incident/make-shell-event-applier log-diagnostic!))

     (defn log-diag! "Internal helper." [reason & kvs]
       (let [base (fx/typed-diag-fx reason)]
         (log-diagnostic! (if (seq kvs) (apply assoc base kvs) base))))

     (defn node-aes-gcm-decrypt
       "Internal helper."
       [key-bytes iv ciphertext]
       (let [key-buf (u8->buf key-bytes)
             iv-buf (u8->buf iv)
             ct-all (u8->buf ciphertext)
             ct-len (.-length ct-all)
             ct-body (.subarray ct-all 0 (- ct-len 16))
             auth-tag (.subarray ct-all (- ct-len 16))
             decipher (.createDecipheriv node-crypto "aes-256-gcm" key-buf iv-buf)]
         (.setAuthTag decipher auth-tag)
         (.toString (.concat js/Buffer #js [(.update decipher ct-body) (.final decipher)]) "utf8")))

     (defn node-relay-auth-hmac
       "Internal helper."
       [secret-buf endpoint body-buf]
       (when (and secret-buf (pos? (.-length secret-buf)))
         (let [hmac (.createHmac node-crypto "sha256" secret-buf)]
           (.update hmac (.from js/Buffer (str endpoint ":") "utf8"))
           (when (and body-buf (pos? (.-length body-buf)))
             (.update hmac body-buf))
           (.digest hmac "hex"))))

     (defn- timing-safe-str-eq?
       [a b]
       (.timingSafeEqual node-crypto (.from js/Buffer a "utf8") (.from js/Buffer b "utf8")))

     (def max-concurrent-mesh-chunk-reads "Internal helper." 2)

     (defn- read-disk-blob-async!
       "Zero-Sync-IO async CAS blob read (`fs.promises`), invoking `(cb result-map)`."
       [state-dir cid shell-atom cb]
       (let [ncid (core-infra/normalize-cid cid)
             fpath (node-shell/blob-file-path state-dir ncid)
             mpath (node-shell/blob-meta-path state-dir ncid)]
         (if-not fpath
           (fail-cb! cb :blob-not-found)
           (-> (.readFile node-fsp fpath)
               (.then (fn [buf]
                        (let [u8 (buf->u8 buf)
                              actual (data/compute-cid u8)]
                          (if (not= ncid actual)
                            (do
                              (apply-shell-event! shell-atom (fx/typed-diag-fx :blob-fs-corrupt {:expected ncid :actual actual}))
                              (fail-cb! cb :blob-cid-mismatch))
                            (-> (if mpath
                                  (-> (.readFile node-fsp mpath "utf8")
                                      (.then (fn [s] (try (edn/read-string s) (catch :default _ nil))))
                                      (.catch (fn [_] nil)))
                                  (js/Promise.resolve nil))
                                (.then (fn [meta-map]
                                         (cb {:ok? true
                                              :path fpath
                                              :blob {:blob/cid ncid
                                                     :blob/media-type (or (:media-type meta-map) "application/octet-stream")
                                                     :blob/bytes u8}}))))))))
               (.catch (fn [e]
                         (if (= "ENOENT" (.-code e))
                           (fail-cb! cb :blob-not-found)
                           (do
                             (apply-shell-event! shell-atom (fx/typed-diag-fx :blob-fs-io-error {:cid ncid :detail (schema/err-msg e)}))
                             (fail-cb! cb :blob-io-error)))))))))

     (defn- read-disk-blob!
       "Boot-only synchronous CAS blob reader (used during initial TLS cert load).
        Runtime HTTP handlers use `read-disk-blob-async!`."
       [state-dir cid shell-atom]
       (let [ncid (core-infra/normalize-cid cid)
             fpath (node-shell/blob-file-path state-dir ncid)
             mpath (node-shell/blob-meta-path state-dir ncid)]
         (if-not (and fpath (.existsSync node-fs fpath))
           {:ok? false :error :blob-not-found}
           (try
             (let [buf (.readFileSync node-fs fpath)
                   u8 (buf->u8 buf)
                   actual (data/compute-cid u8)]
               (if (not= ncid actual)
                 (do
                   (apply-shell-event! shell-atom (fx/typed-diag-fx :blob-fs-corrupt {:expected ncid :actual actual}))
                   {:ok? false :error :blob-cid-mismatch})
                 (let [meta-map (when (and mpath (.existsSync node-fs mpath))
                                  (try (edn/read-string (.readFileSync node-fs mpath "utf8"))
                                       (catch :default _ nil)))]
                   {:ok? true
                    :path fpath
                    :blob {:blob/cid ncid
                           :blob/media-type (or (:media-type meta-map) "application/octet-stream")
                           :blob/bytes u8}})))
             (catch :default e
               (apply-shell-event! shell-atom (fx/typed-diag-fx :blob-fs-io-error {:cid ncid :detail (.-message e)}))
               {:ok? false :error :blob-io-error})))))

     (defn- write-pointers-snapshot-now!
       [state-dir subnet-state shell-atom]
       (try
         (let [dest (.join node-path state-dir "subnet-pointers.fressian")
               encoded (incident/encode-pointers-snapshot subnet-state)]
           (swap! runtime-metrics-atom assoc-in [:pointer-snapshot-debounce :last-saved-ms] (.now js/Date))
           (-> (node-shell/atomic-write-file-async! dest (u8->buf encoded) nil)
               (.catch (fn [e]
                         (apply-shell-event! shell-atom
                                             {:fx/type :fx/diagnose
                                              :reason :snapshot-save-failed
                                              :detail (schema/err-msg e)})))))
         (catch :default e
           (apply-shell-event! shell-atom (fx/typed-diag-fx :snapshot-save-failed {:detail (.-message e)}))
           (js/Promise.resolve nil))))

     (defn flush-pending-pointer-snapshot!
       "Wave 24A (`23A L1`): Flushes any pending debounced pointer snapshot on SIGTERM/shutdown,
        clearing its trailing timer and emitting a counted `:pointer-snapshot-shutdown-flushed` diagnostic."
       []
       (let [deb (:pointer-snapshot-debounce @runtime-metrics-atom)
             sub-atom (:pending-subnet-atom deb)
             plan (incident/plan-pointer-snapshot-shutdown-flush deb (when sub-atom @sub-atom))]
         (when-let [tid (:clear-timer-id plan)]
           (js/clearTimeout tid))
         (swap! runtime-metrics-atom
                (fn [m]
                  (cond-> (update m :pointer-snapshot-debounce
                                  dissoc :timer-id :pending-state :pending-state-dir :pending-shell-atom :pending-subnet-atom)
                    (:flush? plan)
                    (fx/record-diag :pointer-snapshot-shutdown-flushed))))
         (doseq [eff (:effects plan)]
           (log-diagnostic! eff))
         (if (:flush? plan)
           (write-pointers-snapshot-now! (:state-dir plan) (:state plan) (:shell-atom plan))
           (js/Promise.resolve nil))))

     (defn save-pointers-snapshot!
       "Zero-Sync-IO async pointer snapshot persistence via `atomic-write-file-async!`.
        Wave 23A/24A: Nominal path persists immediately; under `:elevated`/`:shedding` pressure,
        debounces trailing encodes via `obs/decide-pointer-snapshot-backoff` with counted `:diagnose`
        and SIGTERM flush tracking (`23A L1`)."
       ([state-dir subnet-state shell-atom]
        (save-pointers-snapshot! state-dir subnet-state shell-atom nil))
       ([state-dir subnet-state shell-atom {:keys [force? subnet-atom]}]
        (when state-dir
          (let [rm @runtime-metrics-atom
                now-ms (.now js/Date)
                dec-res (obs/decide-pointer-snapshot-backoff
                         {:force? (boolean force?)
                          :last-saved-ms (get-in rm [:pointer-snapshot-debounce :last-saved-ms] 0)
                          :now-ms now-ms
                          :pressure-state (get-in rm [:defense-state :pressure-state])})]
            (if (:persist? dec-res)
              (do
                (when-let [prev-tid (get-in rm [:pointer-snapshot-debounce :timer-id])]
                  (js/clearTimeout prev-tid)
                  (swap! runtime-metrics-atom update :pointer-snapshot-debounce
                         dissoc :timer-id :pending-state :pending-state-dir :pending-shell-atom :pending-subnet-atom))
                (write-pointers-snapshot-now! state-dir subnet-state shell-atom))
              (do
                (swap! runtime-metrics-atom
                       (fn [m]
                         (cond-> (update m :pointer-snapshot-debounce assoc
                                         :pending-state subnet-state
                                         :pending-state-dir state-dir
                                         :pending-shell-atom shell-atom
                                         :pending-subnet-atom subnet-atom)
                           (:backed-off? dec-res)
                           (fx/record-diag :pointer-snapshot-backoff-shedding))))
                (doseq [eff (:effects dec-res)]
                  (log-diagnostic! eff))
                (when-not (a-get runtime-metrics-atom :pointer-snapshot-debounce :timer-id)
                  (let [tid (js/setTimeout
                             (fn []
                               (let [latest (or (when subnet-atom @subnet-atom)
                                                (a-get runtime-metrics-atom :pointer-snapshot-debounce :pending-state))]
                                 (swap! runtime-metrics-atom update :pointer-snapshot-debounce
                                        dissoc :timer-id :pending-state :pending-state-dir :pending-shell-atom :pending-subnet-atom)
                                 (when latest
                                   (write-pointers-snapshot-now! state-dir latest shell-atom))))
                             (long (:delay-ms dec-res)))]
                    (when (.-unref tid) (.unref tid))
                    (swap! runtime-metrics-atom assoc-in [:pointer-snapshot-debounce :timer-id] tid)))))))))

     (defn resolve-full-node-ephemeral-keystore-from-argv
       "Internal helper."
       []
       (let [pre (->> (drop 2 (array-seq (.-argv js/process)))
                      (take-while #(not= "--" %))
                      (map #(str/lower-case (str %))))]
         (boolean (some #{"--ephemeral-keystore" "--ephemeral-keystore=true"} pre))))

     (defn- resolve-full-node-passphrase-file-from-argv
       []
       (let [argv (vec (drop 2 (array-seq (.-argv js/process))))]
         (loop [xs argv]
           (when (seq xs)
             (let [a (first xs)]
               (cond
                 (and (= a "--keystore-passphrase-file") (second xs)) (second xs)
                 (str/starts-with? (str a) "--keystore-passphrase-file=")
                 (subs (str a) (count "--keystore-passphrase-file="))
                 :else (recur (rest xs))))))))

     (defn resolve-full-node-keystore-passphrase!
       "Internal helper."
       [shell-atom]
       (let [pw-file (resolve-full-node-passphrase-file-from-argv)
             emit-diag! (fn [d]
                          (when shell-atom (apply-shell-event! shell-atom (assoc d :fx/type :fx/diagnose)))
                          (.write (.-stderr js/process)
                                  (str (js/JSON.stringify (clj->js (assoc d :event "diagnose" :reason (name (:reason d))))) "\n")))]
         (cond
           (schema/non-blank-str? pw-file)
           (if-not (.existsSync node-fs pw-file)
             (do
               (emit-diag! (fx/typed-diag-fx :keystore-passphrase-file-not-found {:path pw-file}))
               {:passphrase nil})
             (let [st (.statSync node-fs pw-file)
                   mode (bit-and (.-mode st) 0777)
                   insecure? (pos? (bit-and mode 0077))
                   pw (str/trim (.readFileSync node-fs pw-file "utf8"))]
               (when insecure?
                 (emit-diag! (fx/typed-diag-fx :keystore-passphrase-file-insecure-perms {:path pw-file})))
               {:passphrase (when-not (str/blank? pw) pw)}))

           :else
           (let [env-pw (aget (.-env js/process) "BITECHO_KEYSTORE_PASSPHRASE")]
             {:passphrase (when (schema/non-blank-str? env-pw) env-pw)}))))

     (defn get-mem-blob!
       "Internal helper."
       [rt ncid sid now-ms]
       (kernel-exec/swap-transition!
        (:subnet-atom rt)
        (fn [cur]
          (let [r (data/get-blob (get-in cur [:data :blobs]) ncid {:subnet sid :now-ms now-ms})]
            [(assoc-in cur [:data :blobs] (:store r)) r]))))

     (defn resolve-cid-blob-async!
       "Zero-Sync-IO async CID blob resolver: hits in-memory cache synchronously, offloads disk reads to `read-disk-blob-async!`."
       [rt cid now-ms cb]
       (if (or (nil? cid) (str/blank? (str cid)))
         (cb-not-found! cb)
         (let [ncid (core-infra/normalize-cid cid)
               inst (subnet-st rt)
               sid (:subnet-id inst)
               denied (into #{} (map core-infra/normalize-cid) (get-in inst [:policy :subnet/denied-cids] #{}))]
           (if (contains? denied ncid)
             (cb {:ok? false :denied? true :error :denied-cid :cid ncid})
             (let [r1 (get-mem-blob! rt ncid sid now-ms)]
               (if (:hit? r1)
                 (cb {:ok? true
                      :cid ncid
                      :blob (:blob r1)
                      :file-path (node-shell/blob-file-path (:state-dir rt) ncid)})
                 (read-disk-blob-async!
                  (:state-dir rt) ncid (:shell-atom rt)
                  (fn [disk-res]
                    (if (:ok? disk-res)
                      (do
                        (server-shared/cache-disk-blob-in-subnet!
                         (:subnet-atom rt) (:shell-atom rt) (:blob disk-res) now-ms log-diagnostic!)
                        (cb {:ok? true
                             :cid ncid
                             :blob (:blob disk-res)
                             :file-path (:path disk-res)}))
                      (cb {:ok? false :error :missing-blob :cid ncid}))))))))))

     (def resolve-cid-blob!
       "Internal helper."
       (fn [rt cid now-ms]
         (server-shared/resolve-cid-blob!
          rt cid now-ms
          {:get-hot-fn get-mem-blob!
           :fetch-cold-fn (fn [r ncid _ t]
                            (let [disk-res (read-disk-blob! (:state-dir r) ncid (:shell-atom r))]
                              (if (:ok? disk-res)
                                (do
                                  (server-shared/cache-disk-blob-in-subnet!
                                   (:subnet-atom r) (:shell-atom r) (:blob disk-res) t log-diagnostic!)
                                  {:ok? true :blob (:blob disk-res) :file-path (:path disk-res)})
                                {:ok? false})))
           :file-entry-fn (fn [r ncid]
                            {:file-path (node-shell/blob-file-path (:state-dir r) ncid)})})))

     (def resolve-path-blob!
       "Internal helper."
       (fn [rt path now-ms]
         (server-shared/resolve-path-blob! rt path now-ms resolve-cid-blob!)))

     (defn eligible-http-peers
       "Internal helper."
       [config]
       (let [peers (get-in config [:cluster :nodes])
             my-id (or (:node/id config) (:node-id config))]
         (when (map? peers)
           (for [[nid pinfo] peers
                 :let [ip (or (:ip4 pinfo) (:ip pinfo) (:host pinfo))
                       port (or (:http-port pinfo) (get-in config [:http :http-port]) 80)]
                 :when (and (not= (name (keyword nid)) (when my-id (name (keyword my-id))))
                            (some? ip))]
             {:node-id (keyword nid) :ip ip :port (long port)}))))

     (defn post-to-peer!
       "Internal helper."
       ([peer endpoint headers body-buf shell-atom diag-reason]
        (post-to-peer! peer endpoint headers body-buf shell-atom diag-reason nil))
       ([peer endpoint headers body-buf shell-atom diag-reason opts]
        (let [done? (id-shared/make-io-cell false)
              finish! (fn [outcome]
                        (when (compare-and-set! done? false true)
                          (when-let [cb (:on-complete opts)]
                            (cb outcome))))
              agent (or (:agent opts) peer-http-agent)]
          (try
            (let [req-opts #js {:hostname (:ip peer)
                                :port (:port peer)
                                :path endpoint
                                :method "POST"
                                :timeout 10000
                                :agent agent
                                :headers (clj->js (assoc headers "Content-Length" (.-length body-buf)))}
                  req (.request node-http req-opts
                                (fn [res]
                                  (let [sc (.-statusCode res)
                                        ra-hdr (when (.-headers res) (aget (.-headers res) "retry-after"))
                                        ra-ms (when (or (= sc 429) (= sc 503))
                                                (core-infra/compute-retry-after-delay-ms ra-hdr 0))
                                        cls (core-infra/classify-peer-replication-response
                                             {:status sc
                                              :peer (:node-id peer)
                                              :reason diag-reason})]
                                    (when-let [diag (:diagnose cls)]
                                      (apply-shell-event! shell-atom diag))
                                    (.resume res)
                                    (finish! {:ok? (:ok? cls)
                                              :status sc
                                              :retry-after-ms ra-ms}))))]
              (.on req "error"
                   (fn [err]
                     (let [msg (or (.-message err) (str err))]
                       (when-let [diag (:diagnose (core-infra/classify-peer-replication-response
                                                   {:error msg
                                                    :peer (:node-id peer)
                                                    :reason diag-reason}))]
                         (apply-shell-event! shell-atom diag))
                       (finish! {:ok? false :error msg}))))
              (.on req "timeout"
                   (fn []
                     (.destroy req)
                     (when-let [diag (:diagnose (core-infra/classify-peer-replication-response
                                                 {:error "timeout"
                                                  :peer (:node-id peer)
                                                  :reason diag-reason}))]
                       (apply-shell-event! shell-atom diag))
                     (finish! {:ok? false :error "timeout"})))
              (.write req body-buf)
              (.end req))
            (catch :default e
              (let [msg (schema/err-msg e)]
                (when-let [diag (:diagnose (core-infra/classify-peer-replication-response
                                            {:error msg
                                             :peer (:node-id peer)
                                             :reason diag-reason}))]
                  (apply-shell-event! shell-atom diag))
                (finish! {:ok? false :error msg})))))))

     (defn replicate-relay-to-peers!
       "Internal helper."
       [rt endpoint body-buf]
       (let [peers (eligible-http-peers (:config rt))]
         (when (and (or (get-in (:config rt) [:cluster :enabled?] false)
                        (seq peers))
                    body-buf
                    (pos? (.-length body-buf)))
           (let [hmac (node-relay-auth-hmac (:tls-secret rt) endpoint body-buf)
                 hdrs (cond-> {"Content-Type" "application/json"
                               "X-Bitecho-Relay-Replicated" "true"}
                        hmac (assoc "X-Bitecho-Relay-Auth" hmac))]
             (doseq [peer peers]
               (post-to-peer! peer endpoint hdrs body-buf (:shell-atom rt) :peer-relay-replicate-failed))))))

     (defn live-rotation-registry
       "Resolves the active `:rotation-registry` across validator, relay, subnet, and static config."
       [rt]
       (incident/resolve-rotation-registry
        (when-let [sa (some-> rt :validator-node :state-atom)] @sa)
        (when-let [ra (:relay-atom rt)] @ra)
        (when-let [sa (:subnet-atom rt)] @sa)
        (:config rt)))

     (defn hydrate-cold-dns-blobs!
       "Internal helper."
       [rt now-ms]
       (let [inst (subnet-st rt)
             sid (:subnet-id inst)
             ptrs (core-record/state-all-pointers (:data inst))
             blobs (get-in inst [:data :blobs :entries] {})]
         (doseq [[[psub ppath] ptr] ptrs
                 :let [cid (:pointer/target ptr)]
                 :when (and (= psub sid)
                            cid
                            (or (str/starts-with? ppath "dns/")
                                (str/starts-with? ppath "acme/challenge/"))
                            (nil? (get-in blobs [cid :bytes])))]
           (resolve-path-blob! rt ppath now-ms))))

     (defn start-node-stun-server!
       "Starts an RFC 5389 UDP STUN Binding responder (`node:dgram`, default UDP `:3478`)
        for Bitecho bootstrap/home nodes (P2P scope #3), delegating datagram handling to
        `server-shared/handle-stun-datagram!`."
       [config _rt on-ready]
       (let [shell-atom (init-cursor! runtime-metrics-atom [:subsystems :stun-shell] (core-infra/init-shell-state :stun-shell))
             _ (apply-shell-event! shell-atom {:type :start})
             gen (:generation @shell-atom)
             bind-ip (or (get-in config [:stun :bind-ip]) (get-in config [:dns :bind-ip]) "0.0.0.0")
             bind-port (long (or (get-in config [:stun :port]) (:stun-port config) stun-proto/default-stun-port))
             limiter-atom (init-cursor! runtime-metrics-atom [:subsystems :stun-limiter] (dns-proto/init-limiter {:capacity 40.0 :refill-per-sec 20.0}))
             sock (.createSocket node-dgram #js {:type "udp4" :reuseAddr true})
             ready-called? (volatile! false)
             emit-ready! (fn [handle]
                           (when-not @ready-called?
                             (vreset! ready-called? true)
                             (on-ready handle)))]
         (.on sock "message"
              (fn [msg rinfo]
                (let [client-ip (or (.-address rinfo) "127.0.0.1")
                      client-port (.-port rinfo)]
                  (server-shared/handle-stun-datagram!
                   limiter-atom (buf->u8 msg) client-ip client-port (.now js/Date)
                   {:send-response! #(.send sock (u8->buf %) client-port client-ip)
                    :on-rate-limited! #(apply-shell-event! shell-atom {:type :drop :reason :stun-rate-limited :detail %})
                    :on-invalid! #(apply-shell-event! shell-atom {:type :drop :reason :stun-invalid-request :detail (name (err-or % :invalid))})
                    :on-send-error! #(apply-shell-event! shell-atom (fx/typed-diag-fx :stun-send-error {:detail (.-message %)}))}))))
         (.on sock "error"
              (fn [err]
                (apply-shell-event! shell-atom (fx/typed-diag-fx :stun-socket-error {:detail (.-message err)}))
                (safe-close! sock)
                (emit-ready! {:shell-atom shell-atom
                              :udp-port 0
                              :error (.-message err)
                              :stop-fn (fn [] nil)})))
         (.bind sock bind-port bind-ip
                (fn []
                  (let [bound-port (.-port (.address sock))]
                    (apply-shell-event! shell-atom {:type :started :generation gen :resources {:sock sock}})
                    (emit-ready! {:shell-atom shell-atom
                                  :udp-port bound-port
                                  :stop-fn (fn []
                                             (apply-shell-event! shell-atom {:type :stop}
                                                                 (fn [{:keys [sock]}]
                                                                   (when sock (safe-close! sock)))))}))))))

     (defn read-req-body-bounded!
       "Internal helper."
       [req max-bytes cb]
       (let [chunks #js []
             st (volatile! {:total 0 :done? false})
             finish! (fn [v over?]
                       (when-not (:done? @st)
                         (vswap! st assoc :done? true)
                         (cb v over?)))]
         (.on req "data"
              (fn [chunk]
                (when-not (:done? @st)
                  (let [n (+ (:total @st) (.-length chunk))]
                    (if (> n max-bytes)
                      (finish! nil true)
                      (do (vswap! st assoc :total n)
                          (.push chunks chunk)))))))
         (.on req "end" #(finish! (.concat js/Buffer chunks) false))
         (.on req "error" (fn [_] (finish! nil false)))))

     (defn stream-buf-response!
       "Streams `buf` to HTTP `res` in 64 KiB chunks honoring `res.write` backpressure (`drain`)
        when larger than 256 KiB, avoiding single-shot large-buffer stalls across `:443` passthrough."
       [^js res ^js buf]
       (let [total (.-length buf)]
         (if (<= total 262144)
           (.end res buf)
           (let [chunk-sz 65536
                 st (volatile! {:pos 0 :closed? false})]
             (.once res "close" (fn [] (vswap! st assoc :closed? true)))
             (.once res "error" (fn [] (vswap! st assoc :closed? true)))
             ((fn write-next! []
                (when-not (:closed? @st)
                  (loop []
                    (let [off (:pos @st)]
                      (if (>= off total)
                        (.end res)
                        (let [end (min total (+ off chunk-sz))
                              slice (.subarray buf off end)]
                          (vswap! st assoc :pos end)
                          (if (.write res slice)
                            (recur)
                            (.once res "drain" write-next!)))))))))))))

     (defn send-json!
       "Internal helper."
       ([res status obj] (send-json! res status obj nil))
       ([res status obj extra-hdrs]
        (when (>= (long status) 500)
          (swap! runtime-metrics-atom update :http-5xx-count inc0))
        (let [body (js/JSON.stringify (clj->js obj))
              buf (.from js/Buffer body "utf8")
              hdrs (clj->js (merge {"Content-Type" "application/json; charset=utf-8"
                                    "Content-Length" (.-length buf)
                                    "Access-Control-Allow-Origin" "*"
                                    "Access-Control-Allow-Methods" "GET, HEAD, POST, OPTIONS"}
                                   extra-hdrs))]
          (.writeHead res status hdrs)
          (.end res buf))))

     (defn send-err!
       "Internal helper."
       [res status err & kvs]
       (let [base {:ok false :error err}]
         (send-json! res status (if (seq kvs) (apply assoc base kvs) base))))

     (defn send-405! "Internal helper." [res] (send-err! res 405 "method-not-allowed"))

     (defn defense-blocked? "Internal helper." [d] (contains? #{:ban :drop} (if (map? d) (:action d) d)))

     (defn send-429-action!
       "Internal helper."
       [res def-dec]
       (let [act (if (map? def-dec) (:action def-dec) def-dec)
             {:keys [retry-after-ms retry-after-sec]} (relay/compute-defense-retry-after def-dec (.now js/Date))]
         (send-json! res 429 {:ok false :error "rate-limited" :action (name (or act :drop))
                              :retry_after_ms retry-after-ms :retry_after_sec retry-after-sec}
                     {"Retry-After" (str retry-after-sec)})))

     (defn send-404-blob! "Internal helper." [res cid] (send-err! res 404 "blob-not-found" :cid cid))

     (defn end-res! "Internal helper." [res method buf] (if (= method "HEAD") (.end res) (.end res buf)))

     (defn parse-node-json-buf
       "Internal helper."
       [body-buf]
       (when (and body-buf (pos? (.-length body-buf)))
         (try-nil #(js->clj (js/JSON.parse (.toString body-buf "utf8"))))))

     (defn with-node-bounded-body!
       "Internal helper."
       ([req res max-bytes on-ok!] (with-node-bounded-body! req res max-bytes nil on-ok!))
       ([req res max-bytes extra-413 on-ok!]
        (read-req-body-bounded!
         req max-bytes
         (fn [body-buf exceeded?]
           (if exceeded?
             (send-json! res 413 (merge {:ok false :error "payload-too-large"} extra-413))
             (on-ok! body-buf))))))

     (defn send-text!
       "Internal helper."
       [res status text method]
       (when (>= (long status) 500)
         (swap! runtime-metrics-atom update :http-5xx-count inc0))
       (let [buf (.from js/Buffer (str text) "utf8")]
         (.writeHead res status #js {"Content-Type" "text/plain; charset=utf-8"
                                     "Content-Length" (.-length buf)})
         (end-res! res method buf)))

     (defn get-header
       "Internal helper."
       [req k]
       (let [v (aget (.-headers req) (str/lower-case k))]
         (if (array? v) (aget v 0) v)))

     (defn current-month-key "Internal helper." []
       (let [d (js/Date.)
             y (.getUTCFullYear d)
             m (inc (.getUTCMonth d))]
         (str y "-" (if (< m 10) (str "0" m) m))))

     (defn current-finalized-epoch
       "Returns the live consensus finalized epoch from the embedded validator state,
        falling back to `(:state-atom rt)` or `(:epoch-atom rt)` if standalone
        (fixes BIP-018-SOAK-F2 follower lag and standalone validator nil `:epoch-atom`)."
       [rt]
       (let [vnode (:validator-node rt)
             vst (when (and vnode (:state-atom vnode)) @(:state-atom vnode))
             rst (when-let [sa (:state-atom rt)] @sa)
             v-fin (long (or (:last-executed-finalized-epoch vst)
                             (:finalized-epoch vst)
                             (:last-executed-finalized-epoch rst)
                             (:finalized-epoch rst)
                             0))
             rt-ep (schema/long0 (when-let [ea (:epoch-atom rt)] @ea))]
         (max v-fin rt-ep)))

     (def full-node-ab-dedup-ttl-ms "Internal helper." 60000)

     (def full-node-ab-dedup-max-nodes "Internal helper." 5000)

     (defn count-tcp-socket-wraps "Internal helper." []
       (try-nil #(when (fn? (aget js/process "_getActiveHandles"))
                   (let [handles (.call (aget js/process "_getActiveHandles") js/process)]
                     (count (filter (fn [h]
                                      (let [ctor (some-> h .-constructor .-name)]
                                        (or (= ctor "Socket") (= ctor "TCPSocketWrap"))))
                                    (array-seq handles)))))))

     (defn resolve-safe-content-root-async!
       "Zero-Sync-IO async static content-root file resolver via `fs.promises`, invoking `(cb result-map)`."
       [content-root req-path cb]
       (if-not (schema/non-blank-str? content-root)
         (cb-not-found! cb)
         (let [subpath (core-infra/sanitize-web-subpath req-path)]
           (if (nil? subpath)
             (fail-cb! cb :forbidden)
             (-> (.realpath node-fsp content-root)
                 (.then (fn [root-real]
                          (let [cand (.resolve node-path root-real (if (str/blank? subpath) "." subpath))]
                            (if (and (not= cand root-real)
                                     (not (str/starts-with? cand (str root-real (.-sep node-path)))))
                              (js/Promise.resolve {:ok? false :error :forbidden})
                              (-> (.realpath node-fsp cand)
                                  (.then (fn [real-p]
                                           (if (and (not= real-p root-real)
                                                    (not (str/starts-with? real-p (str root-real (.-sep node-path)))))
                                             (js/Promise.resolve {:ok? false :error :forbidden})
                                             (-> (.stat node-fsp real-p)
                                                 (.then (fn [st]
                                                          (cond
                                                            (.isFile st) (js/Promise.resolve real-p)
                                                            (.isDirectory st)
                                                            (let [idx-html (.join node-path real-p "index.html")
                                                                  idx-md (.join node-path real-p "index.md")]
                                                              (-> (.access node-fsp idx-html)
                                                                  (.then (fn [_] idx-html))
                                                                  (.catch (fn [_]
                                                                            (-> (.access node-fsp idx-md)
                                                                                (.then (fn [_] idx-md))
                                                                                (.catch (fn [_] nil)))))))
                                                            :else (js/Promise.resolve nil))))
                                                 (.then (fn [target-f]
                                                          (if-not target-f
                                                            (js/Promise.resolve {:ok? false :error :not-found})
                                                            (-> (.readFile node-fsp target-f)
                                                                (.then (fn [buf]
                                                                         (let [cid (sha256-buf-hex buf)
                                                                               ct (core-infra/content-type-for-file (.basename node-path target-f))]
                                                                           {:ok? true
                                                                            :file-path target-f
                                                                            :blob {:blob/cid cid
                                                                                   :blob/media-type ct
                                                                                   :blob/bytes (buf->u8 buf)}}))))))))))))))))
                 (.then (fn [res] (cb res)))
                 (.catch (fn [_] (cb-not-found! cb))))))))

     (def ^:private brotli-compress-opts
       (let [consts (.-constants node-zlib)
             q-key (when consts (.-BROTLI_PARAM_QUALITY consts))
             params #js {}]
         (when (some? q-key)
           (aset params q-key 4))
         #js {:params params}))

     (defn send-compressed-buffer!
       "Sends `raw-buf` with RFC 9110 `ETag`/`If-None-Match` (`304 Not Modified`),
        `Accept-Encoding` (`br` > `gzip` > `identity`) negotiation, bounded `[cid encoding]`
        compression cache, and `Vary: Accept-Encoding` (`FEAT-HTTP-BROTLI-GZIP-APP-SERVING`)."
       [req res rt cid raw-buf status-code ct base-hdrs method limiter-atom]
       (let [total-size (.-length raw-buf)
             etag (or (get base-hdrs "ETag") (when (string? cid) (str "\"" cid "\"")))
             inm (get-header req "if-none-match")
             ae (get-header req "accept-encoding")
             compressible? (core-infra/compressible-content-type? ct)
             base-with-vary (cond-> base-hdrs
                              compressible? (core-infra/merge-vary-accept-encoding)
                              (and etag (not (contains? base-hdrs "ETag"))) (assoc "ETag" etag))
             cache-atom (:compressed-cache-atom rt)
             finish-send! (fn [out-buf encoding]
                            (let [out-len (.-length out-buf)
                                  hdrs (cond-> (assoc base-with-vary "Content-Length" out-len)
                                         encoding (assoc "Content-Encoding" (name encoding)))]
                              (when (and limiter-atom (pos? out-len))
                                (swap! limiter-atom #(-> (dns-proto/record-egress % out-len (current-month-key)) :state)))
                              (.writeHead res (int status-code) (clj->js hdrs))
                              (end-res! res method out-buf)))]
         (if (and (= 200 (int status-code)) (core-infra/etag-matches? inm etag))
           (do
             (.writeHead res 304 (clj->js (dissoc base-with-vary "Content-Length" "Content-Encoding")))
             (.end res))
           (let [encoding (core-infra/should-compress-response?
                           {:content-type ct
                            :size-bytes total-size
                            :accept-encoding ae
                            :supported-encodings [:br :gzip]})
                 cached (when (and encoding cache-atom (string? cid))
                          (core-infra/compression-cache-get @cache-atom cid encoding))]
             (cond
               (nil? encoding)
               (finish-send! raw-buf nil)

               cached
               (finish-send! cached encoding)

               (= encoding :br)
               (.brotliCompress node-zlib raw-buf brotli-compress-opts
                                (fn [err br-buf]
                                  (if (and (nil? err) br-buf (< (.-length br-buf) total-size))
                                    (do
                                      (when (and cache-atom (string? cid))
                                        (swap! cache-atom core-infra/compression-cache-put cid :br br-buf (.-length br-buf)))
                                      (finish-send! br-buf :br))
                                    (finish-send! raw-buf nil))))

               :else
               (.gzip node-zlib raw-buf
                      (fn [err gz-buf]
                        (if (and (nil? err) gz-buf (< (.-length gz-buf) total-size))
                          (do
                            (when (and cache-atom (string? cid))
                              (swap! cache-atom core-infra/compression-cache-put cid :gzip gz-buf (.-length gz-buf)))
                            (finish-send! gz-buf :gzip))
                          (finish-send! raw-buf nil)))))))))

     (defn send-resolved-blob!
       "Internal helper."
       ([req res resolved method extra-headers limiter-atom]
        (send-resolved-blob! req res resolved method extra-headers limiter-atom nil))
       ([req res resolved method extra-headers limiter-atom rt]
        (let [raw-buf (u8->buf (get-in resolved [:blob :blob/bytes]))
              fallback-name (or (get-in resolved [:pointer :pointer/path])
                                (when-let [fp (:file-path resolved)] (.basename node-path fp))
                                (first (str/split (or (.-url req) "/") #"\?" 2)))
              plan (server-shared/plan-resolved-blob-response
                    {:resolved resolved :fallback-name fallback-name :total-size (.-length raw-buf)
                     :inm (get-header req "if-none-match") :range-hdr (get-header req "range")
                     :extra-headers extra-headers :include-vary-on-304? true})]
          (case (:action plan)
            (:not-modified :range-not-satisfiable)
            (do (.writeHead res (:status plan) (clj->js (:headers plan))) (.end res))

            :range
            (let [slice (.subarray raw-buf (:start plan) (inc (:end plan)))]
              (swap! limiter-atom #(-> (dns-proto/record-egress % (.-length slice) (current-month-key)) :state))
              (.writeHead res 206 (clj->js (:headers plan)))
              (end-res! res method slice))

            :full
            (send-compressed-buffer! req res rt (:cid plan) raw-buf 200 (:content-type plan)
                                     (assoc (:auth-headers plan) "Content-Type" (:content-type plan) "Accept-Ranges" "bytes")
                                     method limiter-atom)))))

     (defn resolve-http-remote-ip
       "Resolves real client IP behind internal loopback TLS passthrough (`:https-forwarded-ips`),
        falling back to `req.socket.remoteAddress` (never trusting spoofable `X-Forwarded-For`)."
       [req]
       (let [sock (some-> req .-socket)]
         (incident/resolve-passthrough-client-ip
          (some-> sock .-remoteAddress)
          (some-> sock .-remotePort)
          (get-in @runtime-metrics-atom [:subsystems :https-forwarded-ips]))))

     (defn eval-http-defense!
       "Evaluates HTTP ingress defense against `:defense-state` in `runtime-metrics-atom`
        and logs any returned Rule 5 `:diagnose` effects outside the state transition.
        Wave 17A (`BUG-RELAY-RATE-LIMIT-PRISM-STALL`): optional 4th arg `opts` accepts verified
        `:traffic-class`, `:authenticated?`, and `:source-pubkey` from `relay/extract-authenticated-relay-*-source`."
       ([source-id route now-ms]
        (eval-http-defense! source-id route now-ms nil))
       ([source-id route now-ms opts]
        (let [[dec effs] (id-shared/step-atom-in!
                          runtime-metrics-atom [:defense-state]
                          (fn [dst]
                            (let [[dst' d e] (defense/evaluate-request
                                              dst (cond-> {:source-id source-id
                                                           :traffic-class (or (:traffic-class opts) :unauthenticated-ingress)
                                                           :authenticated? (boolean (:authenticated? opts))
                                                           :route route :now-ms now-ms}
                                                    (:source-pubkey opts) (assoc :source-pubkey (:source-pubkey opts))))]
                              [dst' [d (vec (or e []))]])))]
          (doseq [eff effs] (log-diagnostic! eff))
          dec)))

     (defn check-artifact-http-pressure!
       "Internal helper."
       ([rt method replicated? now-ms]
        (check-artifact-http-pressure! rt method replicated? now-ms nil))
       ([_rt method replicated? now-ms opts]
        (let [m0 @runtime-metrics-atom
              samples (:loop-lag-samples m0)
              latest-lag (schema/long0 (last samples))
              prev-samples (if (> (count samples) 1) (butlast samples) [])
              fd-util (double (or (:fd-utilization-pct opts)
                                  (get-in m0 [:os-telemetry :fd_utilization_pct])
                                  0.0))
              [gate p-effs]
              (kernel-exec/swap-transition!
               runtime-metrics-atom
               (fn [m]
                 (let [dst (:defense-state m)
                       prev-tier (or (:pressure-state dst) :nominal)
                       eff-lag (defense/effective-sustained-lag-ms prev-samples latest-lag prev-tier)
                       [dst' p-map p-effs] (defense/update-adaptive-pressure
                                            dst {:event-loop-lag-ms eff-lag
                                                 :fd-utilization-pct fd-util
                                                 :now-ms now-ms})
                       [m1 gate] (core-infra/evaluate-and-acquire-peer-repl-pressure
                                  (assoc m :defense-state dst')
                                  {:pressure-state (:pressure-state p-map)
                                   :backoff-ms (:backoff-ms p-map)
                                   :method (keyword method)
                                   :replicated? replicated?
                                   :peer-auth-verified? (boolean (:peer-auth-verified? opts))
                                   :public-read-tier? (boolean (:public-read-tier? opts))
                                   :fd-utilization-pct fd-util
                                   :now-ms now-ms})
                       paced? (= :artifact-http-shed-peer-replication-paced (get-in gate [:diagnose :reason]))
                       m2 (if paced?
                            (fx/record-diag m1 :artifact-http-shed-peer-replication-paced)
                            m1)]
                   [m2 [gate p-effs]])))]
          (doseq [eff p-effs]
            (log-diagnostic! eff))
          (if (:slot-acquired? gate)
            (let [released? (volatile! false)
                  release-fn (fn []
                               (when-not @released?
                                 (vreset! released? true)
                                 (swap! runtime-metrics-atom core-infra/release-peer-repl-slot)))]
              (assoc gate :release-slot-fn release-fn))
            gate))))

     (defn read-node-config-blob-utf8
       "Reads a small (`<= 262144 B`) local config or BIP-017a chunk manifest blob by CID from
        hot cache or disk for `lumen-0198` + `FIX-PUBLIC-CHUNK-MANIFEST-BLOB-ACL` public-blob-cid
        resolution. Returns nil on missing/oversized/IO error."
       [rt inst cid]
       (let [ncid (core-infra/normalize-cid cid)
             hot-bs (get-in inst [:data :blobs :entries ncid :bytes])]
         (cond
           (and hot-bs (<= (.-length hot-bs) 262144))
           (.toString (u8->buf hot-bs) "utf8")

           (string? (:state-dir rt))
           (try
             (when-let [p (node-shell/blob-file-path (:state-dir rt) ncid)]
               (when (.existsSync node-fs p)
                 (let [st (.statSync node-fs p)]
                   (when (<= (.-size st) 262144)
                     (.readFileSync node-fs p "utf8")))))
             (catch :default _
               nil))

           :else nil)))

     (defn gate-http-read-auth-with-nonce!
       "Wave 10B / Wave 28A: Delegates epoch-aware read-auth + replay-nonce gating to `server-shared`."
       [rt req method clean-path subnet-id now-ms]
       (server-shared/verify-http-read-auth-with-nonce!
        {:header-fn #(get-header req %)
         :method method
         :clean-path clean-path
         :subnet-id subnet-id
         :now-ms now-ms
         :server-epoch (current-finalized-epoch rt)
         :nonce-atom (:shell-atom rt)
         :on-diagnose-fn (when-let [sa (:shell-atom rt)] #(apply-shell-event! sa %))}))

     (defn check-artifact-read-acl!
       "BIP A Wave 2 (U5) / Wave 10B: Verifies `X-Bitecho-Read-Sig` headers (v2 epoch or N-1 v1)
        with replay-nonce gating and evaluates pure `core-infra/evaluate-artifact-read-acl` for
        `/artifact/v1/{list,pointer,blob}`."
       [rt req method clean-path subnet-id artifact-path cid public-blob-cids now-ms]
       (let [read-auth (gate-http-read-auth-with-nonce! rt req method clean-path subnet-id now-ms)
             read-acl (core-infra/evaluate-artifact-read-acl
                       {:subnet-id subnet-id
                        :artifact-path artifact-path
                        :cid cid
                        :subnet-policies (when (:relay-atom rt) (:subnet-policies @(:relay-atom rt)))
                        :reader-pubkey (:reader read-auth)
                        :read-auth-ok? (:ok? read-auth)
                        :read-auth-error (:error read-auth)
                        :public-blob-cids public-blob-cids
                        :rotation-registry (live-rotation-registry rt)
                        :current-epoch (current-finalized-epoch rt)
                        :enforce-read-acl? (get-in rt [:config :enforce-read-acl?] true)})]
         (when (and (:shell-atom rt) (:diagnose read-acl))
           (apply-shell-event! (:shell-atom rt) (:diagnose read-acl)))
         read-acl))

     (defn send-read-acl-denied!
       "Wave 10B-r2: Emits HTTP 503 + Retry-After on `:server-epoch-unsynced`, or uniform anti-oracle
        HTTP 403 `subnet-read-denied` tagged with `:auth_v2 true` so Wave 10+ clients never downgrade."
       [res read-acl err-label]
       (if (= 503 (:status read-acl))
         (do
           (.setHeader res "Retry-After" "5")
           (send-err! res 503 "server-epoch-unsynced"))
         (send-err! res 403 (or err-label "subnet-read-denied") :auth_v2 true)))

     (defn send-artifact-gate-rejected!
       "Internal helper."
       [rt res kind gate]
       (let [{:keys [status headers body diagnose]} (incident/build-artifact-gate-rejection kind gate)]
         (when (and (:shell-atom rt) diagnose)
           (apply-shell-event! (:shell-atom rt) diagnose))
         (doseq [[k v] headers] (.setHeader res k v))
         (send-json! res status body)))

     (defn wake-relay-waiters!
       "Internal helper."
       [waiters-atom recip broadcast?]
       (let [to-wake (concat (when recip (get @waiters-atom recip #{}))
                             (when (or recip broadcast?) (get @waiters-atom :broadcast #{})))]
         (doseq [wake-fn to-wake]
           (try (wake-fn) (catch :default _ nil)))))

     (defn reduce-relay-atom!
       "Applies `relay/reduce-relay` to `relay-atom` and returns the reducer result map
        without retaining the full `@relay-atom` snapshot in any caller `let` Context."
       [relay-atom ev]
       (kernel-exec/swap-transition!
        relay-atom
        (fn [st]
          (let [r (relay/reduce-relay st ev)]
            [(:state r) r]))))

     (defn check-bounded-waiter-admission
       "Checks bounded long-poll waiter admission without binding the intermediate
        waiter-map snapshot in the caller's lexical `let` Context (M1)."
       [waiters-atom norm-pk wake-fn]
       (let [[_ admitted? w-effs]
             (state-root/admit-bounded-waiter
              (reduce-kv (fn [acc k s]
                           (if (= k :broadcast) acc (assoc acc k (into {} (map-indexed vector s)))))
                         {}
                         @waiters-atom)
              norm-pk
              (str (random-uuid))
              wake-fn)]
         [admitted? w-effs]))

     (defn verify-node-relay-rep-auth
       "Internal helper."
       [req rt endpoint body-buf]
       (server-shared/verify-relay-replication-auth
        {:replicated-header (get-header req "x-bitecho-relay-replicated")
         :auth-header (get-header req "x-bitecho-relay-auth")
         :secret-bytes (:tls-secret rt)
         :endpoint endpoint
         :body-bytes (or body-buf (.alloc js/Buffer 0))
         :compute-hmac-fn node-relay-auth-hmac
         :timing-safe-eq-fn timing-safe-str-eq?}))

     (defn lookup-acme-http01
       "Internal helper."
       [rt token now-ms]
       (when (schema/non-blank-str? token)
         (let [r (resolve-path-blob! rt (str "acme/challenge/" token) now-ms)]
           (if (:ok? r)
             (let [bs (get-in r [:blob :blob/bytes])
                   mt (get-in r [:blob :blob/media-type])]
               (if (= mt "application/fressian")
                 (let [d (:value (fressian/decode-wire-bounded bs))]
                   (when (map? d) (:key-auth d)))
                 (fressian/bytes->utf8 bs)))
             (let [acme-file (.join node-path (:state-dir rt) "acme" (.basename node-path token))]
               (when (.existsSync node-fs acme-file)
                 (str/trim (.readFileSync node-fs acme-file "utf8"))))))))

     (defn decode-directory-blob
       "Decodes a resolved directory descriptor blob (Fressian or JSON) into a map."
       [blob]
       (when-let [b (:blob/bytes blob)]
         (try
           (if (= "application/fressian" (:blob/media-type blob))
             (:value (fressian/decode-wire-bounded b))
             (let [s (.toString (u8->buf b) "utf8")]
               (or (hub-identity/parse-directory-descriptor-text s)
                   (js->clj (js/JSON.parse s) :keywordize-keys true))))
           (catch :default _ nil))))

     (defn- resolve-faucet-validator-urls
       "Resolves upstream validator HTTPS URLs for standalone faucet epoch sync and Spend-DAC
        validator forwarding (BIP-038 Gaps 1 & 2)."
       [config]
       (let [raw (or (get-in config [:faucet :validator-urls])
                     (get-in config [:faucet :upstream-urls])
                     (:validator-bootstrap-urls config)
                     (when (string? (:validator-bootstrap config))
                       (when (str/starts-with? (str/trim (:validator-bootstrap config)) "http")
                         [(:validator-bootstrap config)]))
                     (when (sequential? (:validator-bootstrap config))
                       (:validator-bootstrap config))
                     ["https://ns1.bitecho.org"
                      "https://ns2.bitecho.org"
                      "https://ns3.bitecho.org"])]
         (->> raw
              (keep (fn [u]
                      (when (and (string? u) (str/starts-with? (str/trim u) "http"))
                        (str/replace (str/trim u) #"/+$" ""))))
              distinct
              vec)))

     (defn poll-standalone-faucet-epoch!
       "Fetches `/statusz` across upstream validator URLs when running standalone (`:validator-node nil`)
        and monotonically advances `(:epoch-atom rt)` via `faucet/select-upstream-finalized-epoch`."
       [rt]
       (when (and (nil? (:validator-node rt))
                  (some? (:epoch-atom rt)))
         (let [urls (resolve-faucet-validator-urls (:config rt))
               total (count urls)]
           (when (pos? total)
             (let [acc-atom (id-shared/make-io-cell {:snaps [] :done 0})
                   finish! (fn []
                             (let [{:keys [snaps done]} (swap! acc-atom update :done inc)]
                               (when (= done total)
                                 (let [res (faucet/select-upstream-finalized-epoch @(:epoch-atom rt) snaps)]
                                   (if (:ok? res)
                                     (swap! (:epoch-atom rt) max (:finalized-epoch res))
                                     (when-let [d (:diagnose res)]
                                       (apply-shell-event! (:shell-atom rt) d)))))))
                   add-snap! (fn [parsed] (swap! acc-atom update :snaps conj parsed))]
               (doseq [base urls]
                 (try
                   (let [target-url (str base "/statusz")
                         mod (if (str/starts-with? target-url "https://") node-https node-http)
                         req (.get mod target-url
                                   #js {:timeout 5000}
                                   (fn [^js resp]
                                     (let [chunks #js []]
                                       (.on resp "data" (fn [c] (.push chunks c)))
                                       (.on resp "end"
                                            (fn []
                                              (try
                                                (let [txt (.toString (.concat js/Buffer chunks) "utf8")
                                                      parsed (js->clj (js/JSON.parse txt) :keywordize-keys true)]
                                                  (add-snap! parsed))
                                                (catch :default _ nil))
                                              (finish!))))))]
                     (.on req "error" (fn [_] (finish!)))
                     (.on req "timeout" (fn [] (.destroy req) (finish!))))
                   (catch :default _ (finish!)))))))))

     (defn start-standalone-faucet-epoch-loop!
       "BIP-038 Gap 1 (M1): Runs `poll-standalone-faucet-epoch!` immediately at startup and
        every 15s when running as a standalone faucet (`:validator-node nil`, `:faucet {:enabled? true}`)."
       [config rt]
       (when (and (nil? (:validator-node rt))
                  (boolean (get-in config [:faucet :enabled?] false)))
         (poll-standalone-faucet-epoch! rt)
         (let [interval-ms (long (get-in config [:faucet :epoch-sync-interval-ms] 15000))]
           (js/setInterval #(poll-standalone-faucet-epoch! rt) interval-ms))))

     (defn forward-faucet-spend-dac-issue!
       "Forwards `:submit-vault-spend-dac-issue` effects from `POST /faucet/v1/spend-dac` to
        configured upstream validators as signed Fressian agent envelopes (`envelope_hex`, H1),
        emitting counted `:diagnose` on failure."
       [rt sd-res]
       (let [urls (resolve-faucet-validator-urls (:config rt))
             signer (when (and (:default-sender rt) (:node-privkey rt))
                      {:pubkey (:default-sender rt)
                       :privkey (:node-privkey rt)})
             fwd (faucet/build-validator-spend-dac-forward sd-res urls signer)]
         (if-not (:ok? fwd)
           (do
             (when-let [d (:diagnose fwd)]
               (apply-shell-event! (:shell-atom rt) d))
             [])
           (let [targets (mapv :url (:requests fwd))]
             (doseq [{:keys [url envelope-hex]} (:requests fwd)]
               (try
                 (let [body-str (js/JSON.stringify
                                 (clj->js {:envelope_hex envelope-hex}))
                       body-buf (.from js/Buffer body-str "utf8")
                       mod (if (str/starts-with? url "https://") node-https node-http)
                       req (.request mod url
                                     #js {:method "POST"
                                          :timeout 8000
                                          :headers #js {"Content-Type" "application/json"
                                                        "Content-Length" (.-length body-buf)}}
                                     (fn [^js resp]
                                       (.resume resp)
                                       (when (>= (schema/long0 (.-statusCode resp) 500) 400)
                                         (apply-shell-event! (:shell-atom rt)
                                                             {:fx/type :fx/diagnose
                                                              :reason :faucet-validator-forward-failed
                                                              :url url
                                                              :status (.-statusCode resp)}))))]
                   (.on req "error"
                        (fn [e]
                          (apply-shell-event! (:shell-atom rt)
                                              {:fx/type :fx/diagnose
                                               :reason :faucet-validator-forward-failed
                                               :url url
                                               :error (schema/err-msg e)})))
                   (.on req "timeout"
                        (fn []
                          (.destroy req)
                          (apply-shell-event! (:shell-atom rt)
                                              {:fx/type :fx/diagnose
                                               :reason :faucet-validator-forward-failed
                                               :url url
                                               :error "timeout"})))
                   (.write req body-buf)
                   (.end req))
                 (catch :default e
                   (apply-shell-event! (:shell-atom rt)
                                       {:fx/type :fx/diagnose
                                        :reason :faucet-validator-forward-failed
                                        :url url
                                        :error (schema/err-msg e)}))))
             targets))))

     (defn check-node-legacy-http-sunset!
       "Internal helper."
       [res rt clean-path proceed!]
       (let [env-enforced? (= "true" (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_ENFORCED") str str/lower-case))
             env-ep-raw (some-> (.-env js/process) (gobj/get "BITECHO_LEGACY_HTTP_SUNSET_EPOCH"))
             env-ep (when (and (string? env-ep-raw) (re-matches #"\d+" env-ep-raw)) (js/parseInt env-ep-raw 10))
             chk (incident/check-legacy-http-sunset
                  clean-path {:rt rt :env-enforced? env-enforced? :env-epoch env-ep :current-epoch (current-finalized-epoch rt)})]
         (if-not (:allowed? chk)
           (send-json! res (:status chk) {:ok false :error (name (:error chk)) :hint (:hint chk)})
           (proceed!))))

     (defn check-node-status-rate-limit!
       "Internal helper."
       [req http-shell-atom now-ms]
       (let [client-ip (resolve-http-remote-ip req)
             rl-res (kernel-exec/swap-transition!
                     runtime-metrics-atom
                     (fn [rm]
                       (let [r (incident/check-status-rate-limit (:status-rate-limiter rm) client-ip now-ms)]
                         [(assoc rm :status-rate-limiter (:state r)) r])))]
         (when (and (not (:allowed? rl-res)) (:diagnose rl-res))
           (apply-shell-event! http-shell-atom (:diagnose rl-res)))
         rl-res))

     (defn send-descriptor-response!
       "Internal helper."
       [res {:keys [status headers body]} extra-hdrs method]
       (let [buf (when (some? body) (.from js/Buffer (str body) "utf8"))
             hdrs (cond-> (merge extra-hdrs headers)
                    buf (assoc "Content-Length" (.-length buf)))]
         (.writeHead res status (clj->js hdrs))
         (if (or (= method "HEAD") (nil? buf)) (.end res) (.end res buf))))

     (defn attach-idle-timeout!
       "Attaches an idle destroy timeout to a `node:net` socket from a top-level lexical
        scope so V8's shared `Context` NEVER retains caller buffers (`buf`/`u8`) for the
        lifetime of the socket."
       [^js sock ms]
       (.setTimeout sock (long ms)
                    (fn []
                      (when-not (.-destroyed sock)
                        (.destroy sock)))))

     (defn get-validator-writer-atom
       "Internal helper."
       [state-dir node-id keep-epochs min-keep]
       (let [k (str state-dir "::" (snap/sanitize-node-id node-id))]
         (when-not (a-get runtime-metrics-atom :validator-writer-atoms k)
           (swap! runtime-metrics-atom
                  (fn [rm]
                    (if (get-in rm [:validator-writer-atoms k])
                      rm
                      (assoc-in rm [:validator-writer-atoms k]
                                (snap/init-writer-state {:node-id node-id
                                                         :keep-epochs (or keep-epochs snap/default-keep-epochs)
                                                         :min-keep (or min-keep snap/default-min-keep)}))))))
         (root-path-cursor [:validator-writer-atoms k])))

     (defn prune-validator-snapshots-async!
       "Internal helper."
       [state-dir writer-atom eff]
       (let [gen (:generation eff)
             nid (:node-id eff)
             cur-ep (:current-epoch eff)
             keep-epochs (:keep-epochs eff)
             min-keep (:min-keep eff)]
         (-> (.readdir node-fsp state-dir)
             (.then (fn [entries]
                      (let [filenames (vec (array-seq entries))
                            {:keys [delete]} (snap/plan-snapshot-retention
                                              nid filenames cur-ep
                                              {:keep-epochs keep-epochs :min-keep min-keep})]
                        (js/Promise.all
                         (clj->js
                          (mapv (fn [fname]
                                  (-> (.unlink node-fsp (.join node-path state-dir fname))
                                      (.catch (fn [_] nil))))
                                delete)))
                        (count delete))))
             (.then (fn [del-count]
                      (doseq [d (kernel-exec/swap-transition!
                                 writer-atom
                                 #(snap/transition-writer % {:type :prune-succeeded
                                                             :generation gen
                                                             :deleted-count del-count}))]
                        (when (fx/diagnose? d)
                          (log-diagnostic! d)))))
             (.catch (fn [e]
                       (doseq [d (kernel-exec/swap-transition!
                                  writer-atom
                                  #(snap/transition-writer % {:type :prune-failed
                                                              :generation gen
                                                              :error (schema/err-msg e)}))]
                         (when (fx/diagnose? d)
                           (log-diagnostic! d))))))))

     (defn maybe-refresh-post-gc-anchor!
       "Internal helper."
       ([attributed-bytes] (maybe-refresh-post-gc-anchor! attributed-bytes nil))
       ([attributed-bytes current-ab]
        (id-shared/refresh-post-gc-anchor!
         #(:post-gc-anchor @runtime-metrics-atom)
         (fn [ab attr now-ms]
           (swap! runtime-metrics-atom status-core/transition-full-node-runtime-metrics
                  {:type :post-gc-anchor-reset :ab ab :attr attr :now-ms now-ms}))
         (fn [ab attr]
           (swap! runtime-metrics-atom status-core/transition-full-node-runtime-metrics
                  {:type :post-gc-anchor-snap-down :ab ab :attr attr}))
         attributed-bytes current-ab (.now js/Date))))

     (defn sample-or-init-runtime-baseline-ab-bytes
       "Internal helper."
       ([current-ab app-buckets-bytes] (sample-or-init-runtime-baseline-ab-bytes current-ab app-buckets-bytes false))
       ([current-ab app-buckets-bytes post-gc?]
        (let [updated (swap! runtime-metrics-atom status-core/transition-full-node-runtime-metrics
                             {:type :sample-runtime-baseline-ab :current-ab current-ab
                              :app-buckets-bytes app-buckets-bytes :now-ms (.now js/Date) :post-gc? (boolean post-gc?)})]
          (schema/long0 (get-in updated [:runtime-baseline-ab :bytes])))))

     (defn encode-snapshot-chunked-async!
       "BIP-027 S2 / BIP-028 Phase 4: Cooperatively encodes `safe-state` to standard Fressian bytes using
        `fressian/init-chunked-encode` + `fressian/encode-step`, yielding via `js/setTimeout`
        (giving libuv's poll phase a guaranteed I/O window between ~4 ms work slices) so
        event-loop lag stays within the BIP-014 <=50 ms budget even on 0.25 vCPU e2-micro.
        Checks `(abort?)` and `deadline-ms` before every slice."
       [safe-state {:keys [slice-budget-ms yield-ms max-items-per-step deadline-ms abort? reusable-writer]} on-done on-abort on-error]
       (let [budget (max 1 (schema/long0 slice-budget-ms 4))
             gap-ms (max 1 (schema/long0 yield-ms 8))
             t0 (.now js/Date)
             enc-state (id-shared/make-io-cell {:cpu-ms 0
                                                :enc (fressian/init-chunked-encode
                                                      safe-state
                                                      (cond-> {:max-items-per-step (schema/long0 max-items-per-step fressian/default-chunked-encode-max-items)}
                                                        reusable-writer (assoc :reusable-writer reusable-writer)))})]
         (letfn [(run-slice! []
                   (js/setTimeout
                    (fn []
                      (try
                        (let [now (.now js/Date)]
                          (cond
                            (and (fn? abort?) (abort?))
                            (do
                              (swap! enc-state update :enc fressian/abort-chunked-encode :aborted)
                              (when on-abort (on-abort :aborted)))

                            (and (number? deadline-ms) (> now (long deadline-ms)))
                            (do
                              (swap! enc-state update :enc fressian/abort-chunked-encode :deadline-exceeded)
                              (when on-abort (on-abort :deadline-exceeded)))

                            :else
                            (let [slice-t0 now
                                  st' (loop [st (:enc @enc-state)]
                                        (if (or (:done? st)
                                                (:aborted? st)
                                                (>= (- (.now js/Date) slice-t0) budget))
                                          st
                                          (recur (fressian/encode-step st))))
                                  slice-cpu (max 0 (- (.now js/Date) slice-t0))
                                  updated (swap! enc-state #(-> % (update :cpu-ms + slice-cpu) (assoc :enc st')))]
                              (cond
                                (:done? st')
                                (let [encoded-u8 (fressian/finalize-chunked-encode st')
                                      cpu-ms (long (:cpu-ms updated))
                                      wall-ms (max 0 (- (.now js/Date) t0))]
                                  (swap! runtime-metrics-atom assoc
                                         :snapshot-encode-cpu-ms cpu-ms
                                         :snapshot-encode-wall-ms wall-ms)
                                  (on-done encoded-u8 cpu-ms wall-ms))

                                (:aborted? st')
                                (when on-abort (on-abort (:abort-reason st')))

                                :else
                                (run-slice!)))))
                        (catch :default e
                          (swap! enc-state update :enc fressian/abort-chunked-encode :encode-error)
                          (when on-error (on-error e)))))
                    gap-ms))]
           (run-slice!))))

     (defn record-snapshot-encode-telemetry!
       "Internal helper."
       ([encode-ms snap-bytes]
        (record-snapshot-encode-telemetry! encode-ms encode-ms snap-bytes))
       ([cpu-ms wall-ms snap-bytes]
        (let [warn-ms (schema/long0 (some-> (aget (.-env js/process) "BITECHO_SNAPSHOT_ENCODE_WARN_MS") js/parseInt) (:snapshot-encode-ms status-core/default-latency-thresholds))
              [next-ring slow-effs] (status-core/record-latency-sample
                                     (:snapshot-encode-samples @runtime-metrics-atom)
                                     cpu-ms
                                     {:max-samples status-core/default-latency-ring-max
                                      :warn-ms warn-ms
                                      :diag-reason :snapshot-encode-slow})
              ratio-eval (status-core/evaluate-cpu-wall-ratio cpu-ms wall-ms)]
          (swap! runtime-metrics-atom
                 (fn [m]
                   (cond-> (assoc m
                                  :last-snapshot-encode-ms wall-ms
                                  :snapshot-encode-cpu-ms cpu-ms
                                  :snapshot-encode-wall-ms wall-ms
                                  :snapshot-encode-cpu-wall-ratio (:ratio ratio-eval)
                                  :cpu-throttle-suspected? (boolean (:cpu-throttle-suspected? ratio-eval))
                                  :last-snapshot-bytes snap-bytes
                                  :snapshot-encode-samples next-ring)
                     (seq slow-effs) (fx/record-diag :snapshot-encode-slow)
                     (:cpu-throttle-suspected? ratio-eval) (fx/record-diag :host-cpu-throttle-detected))))
          (doseq [eff (:effects ratio-eval)]
            (log-diagnostic! eff)))))

     (defn load-validator-state-from-disk
       "Boot-time validator snapshot loader (explicit BIP-014 boot exception).
        Scans the state directory via `bitecho.snapshot.core/select-latest-snapshot` to load the
        highest-epoch immutable `snapshot-<node>-epoch-<012d>.fressian`, falling back seamlessly
        to legacy `snapshot-<node>.edn` when present. Reaps stale `.tmp` snapshot orphans (BIP-027 S2).
        Rejects legacy Nippy ('NPY') fail-closed."
       ([filepath]
        (load-validator-state-from-disk filepath nil))
       ([filepath node-id]
        (when filepath
          (try
            (let [state-dir (.dirname node-path (str filepath))
                  legacy-name (.basename node-path (str filepath))
                  selected-path (if (and node-id (.existsSync node-fs state-dir))
                                  (let [entries (vec (array-seq (.readdirSync node-fs state-dir)))
                                        orphans (snap/find-orphan-snapshot-tmp-files node-id entries)
                                        _ (doseq [tmp-name orphans]
                                            (try
                                              (.unlinkSync node-fs (.join node-path state-dir tmp-name))
                                              (inc-diag! :snapshot-orphan-tmp-cleaned)
                                              (log-diag! :snapshot-orphan-tmp-cleaned
                                                         :node-id (snap/sanitize-node-id node-id)
                                                         :file tmp-name)
                                              (catch :default _ nil)))
                                        sel (snap/select-latest-snapshot node-id entries legacy-name)]
                                    (when sel (.join node-path state-dir sel)))
                                  (when (.existsSync node-fs filepath) filepath))]
              (when (and selected-path (.existsSync node-fs selected-path))
                (or (core-mesh/decode-snapshot-bytes (buf->u8 (.readFileSync node-fs selected-path)))
                    (throw (ex-info "Snapshot decode returned nil" {:error :validator-snapshot-corrupt-halt :file selected-path})))))
            (catch :default e
              (log-diag! :validator-snapshot-corrupt-halt :file filepath :detail (.-message e))
              (throw e))))))

     (def execute-mesh-conn-effects!
       "Internal helper."
       (fn [effects]
         (kernel-exec/exec-conn-effects!
          effects
          {:close-node! api/close!
           :on-diagnose! log-diagnostic!})))

     (def apply-mesh-conn-event!
       "Internal helper."
       (fn
         ([conns-atom k event]
          (server-shared/apply-mesh-conn-event! conns-atom k event execute-mesh-conn-effects!))
         ([conns-atom k event opts]
          (server-shared/apply-mesh-conn-event! conns-atom k event execute-mesh-conn-effects! opts))))

     (def reap-idle-anon-agent-conns!
       "Internal helper."
       (fn
         ([agent-conns]
          (reap-idle-anon-agent-conns! agent-conns core-infra/default-anon-agent-idle-ms))
         ([agent-conns max-age-ms]
          (let [now-ms (.now js/Date)
                anon-hashes-snapshot (:anon-source-hashes @runtime-metrics-atom)]
            (server-shared/reap-idle-anon-agent-conns!
             agent-conns max-age-ms core-infra/default-auth-agent-idle-ms now-ms
             {:apply-event! (fn [a k ev]
                              (apply-mesh-conn-event! a k ev {:max-tombstones core-mesh/default-max-agent-conn-tombstones}))
              :max-tombstones core-mesh/default-max-agent-conn-tombstones
              :on-diagnostics! (fn [effs]
                                 (let [def-effs
                                       (kernel-exec/swap-transition!
                                        runtime-metrics-atom
                                        (fn [m]
                                          (let [m1 (update m :diagnostics
                                                           #(update (or % {}) :agent-conn-idle-reaped (fnil + 0) (count effs)))
                                                reaped-keys (keep :conn-key effs)
                                                m2 (update m1 :anon-source-hashes #(apply dissoc (or % {}) reaped-keys))]
                                            (reduce
                                             (fn [[acc acc-effs] eff]
                                               (let [k (:conn-key eff)
                                                     sh (or (get (:anon-source-hashes m1) k) (get anon-hashes-snapshot k))]
                                                 (if (and (false? (:authenticated? eff)) (string? sh))
                                                   (let [[dst' _ reffs] (defense/record-dtls-unauth-idle-reap
                                                                         (:defense-state acc)
                                                                         {:source-hash sh :route "/dtls/agent-idle-reap" :now-ms now-ms})]
                                                     [(assoc acc :defense-state dst') (into acc-effs reffs)])
                                                   [acc acc-effs])))
                                             [m2 []]
                                             effs))))]
                                   (doseq [eff effs] (log-diagnostic! eff))
                                   (doseq [deff def-effs] (log-diagnostic! deff))))})))))

     (def forward-gossip-to-agents!
       "Internal helper."
       (fn [agent-conns frozen-evt exclude-sender]
         (server-shared/forward-gossip-to-agents!
          agent-conns frozen-evt exclude-sender
          {:apply-event! apply-mesh-conn-event!
           :require-established? true
           :subnet-policies (:active-subnet-policies @runtime-metrics-atom)
           :rotation-registry (:active-rotation-registry @runtime-metrics-atom)})))

     (def replay-cached-gossip-to-agent!
       "Internal helper."
       (fn [state-atom agent-conns conn-key]
         (server-shared/replay-cached-gossip-to-agent!
          (when state-atom @state-atom) agent-conns conn-key
          {:apply-event! apply-mesh-conn-event!
           :subnet-policies (:active-subnet-policies @runtime-metrics-atom)
           :rotation-registry (:active-rotation-registry @runtime-metrics-atom)})))

     (defn send-net-out-cmd!
       "Internal helper."
       [ctx cmd]
       (try
         (let [{:keys [identity agent-conns]} ctx
               targets (core-mesh/extract-command-target-hexes cmd)
               evt (core-mesh/command->network-event cmd (:pubkey-hex identity))
               frozen (fressian/encode-wire evt)]
           (server-shared/deliver-net-out-targets! ctx targets evt frozen apply-mesh-conn-event!)
           (when (and (or (= (:op cmd) :send-gossip)
                          (= (:type cmd) :send-gossip)
                          (= (:type evt) :receive-gossip))
                      agent-conns)
             (forward-gossip-to-agents! agent-conns frozen nil)))
         (catch :default e
           (log-diag! :net-out-error :detail (.-message e)))))

     (defn enrich-conns-with-dtls
       "Enriches each connection map in `conns-map` with live negotiated `:dtls-version` and `:dtls-group`
        from `(:dtls/engine @(:state-atom (:node c)))` at the shell boundary (Rule 2 Sans-IO)."
       [conns-map]
       (into {}
             (map (fn [[k c]]
                    (let [eng (some-> (:node c) :state-atom deref :dtls/engine)]
                      [k (cond-> c
                           eng (assoc :dtls-version (dtls/negotiated-version eng)
                                      :dtls-group (dtls/negotiated-group eng)))])))
             (or conns-map {})))

     (defn post-https-artifact!
       "Best-effort HTTPS POST to an infra node `/artifact/v1/*` endpoint with bounded timeout and
        counted `:diagnose` on failure (`Rule 5`)."
       ([hostname path content-type body-buf on-done]
        (post-https-artifact! hostname path content-type body-buf nil on-done))
       ([hostname path content-type body-buf extra-headers on-done]
        (try
          (let [hdrs (merge {"Content-Type" content-type
                             "Content-Length" (.-length body-buf)}
                            extra-headers)
                req (.request node-https
                              #js {:hostname hostname
                                   :agent peer-https-agent
                                   :port 443
                                   :path path
                                   :method "POST"
                                   :timeout 5000
                                   :headers (clj->js hdrs)}
                              (fn [res]
                                (.resume res)
                                (let [sc (.-statusCode res)]
                                  (on-done (and (>= sc 200) (< sc 300)) sc))))]
            (.on req "error" (fn [e] (on-done false (.-message e))))
            (.on req "timeout" (fn [] (.destroy req)))
            (.end req body-buf))
          (catch :default e
            (on-done false (.-message e))))))

     (defn- telemetry-lifecycle-path
       [state-dir nid]
       (when state-dir
         (.join node-path (str state-dir) (str "telemetry-lifecycle-" nid ".edn"))))

     (defn load-telemetry-lifecycle-ledger!
       "Internal helper."
       [state-dir nid now-ms]
       (let [p (telemetry-lifecycle-path state-dir nid)
             prev (when (and p (.existsSync node-fs p))
                    (try
                      (edn/read-string (.readFileSync node-fs p "utf8"))
                      (catch :default _ nil)))
             next-ledger (obs/record-startup-event prev {:node-id nid :now-ms now-ms})]
         (when p
           (try
             (let [tmp (str p ".tmp")]
               (-> (.writeFile (.-promises node-fs) tmp (pr-str next-ledger) "utf8")
                   (.then #(.rename (.-promises node-fs) tmp p))
                   (.catch (fn [_] nil))))
             (catch :default _ nil)))
         next-ledger))

     (defn persist-telemetry-lifecycle-async!
       "Internal helper."
       [state-dir nid ledger]
       (when-let [p (telemetry-lifecycle-path state-dir nid)]
         (try
           (let [tmp (str p ".tmp")]
             (-> (.writeFile (.-promises node-fs) tmp (pr-str ledger) "utf8")
                 (.then #(.rename (.-promises node-fs) tmp p))
                 (.catch (fn [_] nil))))
           (catch :default _ nil))))

     (defn persist-telemetry-shutdown-marker!
       "Internal helper."
       [state-dir nid ledger-atom]
       (let [now-ms (.now js/Date)
             marked (swap! ledger-atom obs/record-shutdown-marker {:now-ms now-ms :cause :planned-deploy})]
         (when-let [p (telemetry-lifecycle-path state-dir nid)]
           (try
             (let [tmp (str p ".tmp")]
               (.writeFileSync node-fs tmp (pr-str marked) "utf8")
               (.renameSync node-fs tmp p))
             (catch :default _ nil)))))

     (defn fetch-url-bytes-async!
       "Fetches raw bytes from an HTTP/HTTPS URL asynchronously for P-UPD-1 / BIP-022 Stage D.1
        auto-updates, using a dedicated non-pooled socket (`agent: false`, `Connection: close`,
        `Accept-Encoding: identity`), explicit `aborted`/`close`/truncation detection, optional
        HTTP `Range: bytes=S-E`, and a hard total transfer deadline."
       ([url-str timeout-ms cb]
        (fetch-url-bytes-async! url-str timeout-ms nil cb))
       ([url-str timeout-ms extra-opts cb]
        (let [req-atom (id-shared/make-io-cell {:settled? false :total-timer nil :active-req nil :received-len 0})
              done! (fn [res]
                      (let [prev (swap-prev! req-atom assoc :settled? true :total-timer nil)]
                        (when-not (:settled? prev)
                          (when-let [t (:total-timer prev)]
                            (js/clearTimeout t))
                          (cb res))))
              total-deadline-ms (long (or (:total-timeout-ms extra-opts) timeout-ms 30000))
              inactivity-ms (long (min 15000 (or timeout-ms 15000)))
              range-vec (:range extra-opts)]
          (try
            (let [https? (str/starts-with? (str/lower-case (str url-str)) "https://")
                  ^js url-obj (js/URL. url-str)
                  ^js client (if https? node-https node-http)
                  hdrs #js {"Connection" "close"
                            "Accept-Encoding" "identity"}
                  _ (when (and (vector? range-vec) (= 2 (count range-vec)))
                      (gobj/set hdrs "Range" (str "bytes=" (first range-vec) "-" (second range-vec))))
                  ^js req (.request
                           client
                           #js {:protocol (.-protocol url-obj)
                                :hostname (.-hostname url-obj)
                                :port (or (not-empty (str (.-port url-obj))) (if https? 443 80))
                                :path (str (.-pathname url-obj) (.-search url-obj))
                                :method "GET"
                                :agent false
                                :headers hdrs
                                :timeout inactivity-ms}
                           (fn [^js res]
                             (id-shared/attach-node-http-byte-response-handlers!
                              res {:settled?-fn #(:settled? @req-atom)
                                   :done! done!
                                   :compact-chunks-fn #(crypto/compact-u8 (js/Buffer.concat %))})))]
              (swap! req-atom assoc
                     :active-req req
                     :total-timer
                     (js/setTimeout (fn []
                                      (when-let [^js r (:active-req @req-atom)]
                                        (safe-destroy! r))
                                      (done! {:ok? false :status 408 :error "total-transfer-timeout"}))
                                    total-deadline-ms))
              (.on req "timeout" (fn [] (.destroy req) (done! {:ok? false :status 408 :error "timeout"})))
              (.on req "error" (fn [err] (done! {:ok? false :status 500 :error (str err)})))
              (.end req))
            (catch :default e
              (done! {:ok? false :status 500 :error (str e)}))))))

     (defn list-open-peer-conns
       "Returns a vector of `[peer-hex conn]` entries whose DataChannel is strictly `:open` (BIP-022 Stage D.1 F6)."
       [peer-conns]
       (if peer-conns
         (->> @peer-conns
              (filter (fn [[_ c]] (and (= :open (:phase c)) (some? (:node c)))))
              vec)
         []))

     (defn fetch-bundle-from-peer-mesh-async!
       "Queries connected open DataChannel peers with real `:artifact-blob-chunk-req` frames
        via `state-root/init-mesh-chunk-assembly` -> `state-root/reduce-mesh-chunk-response`, scoped strictly
        by `:req-id`, with 1 per-chunk retry and peer failover (BIP-022 Stage D.1 F1)."
       [peer-conns cid eff cb]
       (let [open-peers (list-open-peer-conns peer-conns)]
         (if (empty? open-peers)
           (cb {:ok? false :reason :mesh-disconnected})
           (let [gen (schema/long0 (:generation eff) 1)
                 chunk-bytes (schema/long0 (:chunk-size-bytes eff) state-root/default-mesh-chunk-size-bytes)
                 probe-ms (schema/long0 (:probe-timeout-ms eff) state-root/default-mesh-probe-timeout-ms)
                 chunk-ms (schema/long0 (:chunk-timeout-ms eff) state-root/default-mesh-chunk-timeout-ms)
                 total-ms (schema/long0 (:total-timeout-ms eff) (state-root/compute-mesh-fetch-ceiling-ms 0))
                 overall-atom (id-shared/make-io-cell {:settled? false :timer nil})
                 finish! (fn [res]
                           (let [prev (swap-prev! overall-atom assoc :settled? true :timer nil)]
                             (when-not (:settled? prev)
                               (when-let [t (:timer prev)]
                                 (js/clearTimeout t))
                               (cb res))))
                 try-peer!
                 (fn try-peer! [idx last-err]
                   (when-not (:settled? @overall-atom)
                     (if (>= idx (count open-peers))
                       (finish! {:ok? false :reason (or last-err :not-found)})
                       (let [[peer-hex conn] (nth open-peers idx)
                             peer-node (:node conn)
                             ch-id (or (core-mesh/conn-channel-id conn) 0)
                             req-id (str "full-mesh-upd-" gen "-" idx "-" (subs (str cid) 0 (min 8 (count (str cid)))) "-" (.now js/Date))
                             peer-atom (id-shared/make-io-cell {:asm (state-root/init-mesh-chunk-assembly cid chunk-bytes)
                                                                :settled? false
                                                                :chunk-timer nil})
                             cleanup-peer! (fn []
                                             (swap! runtime-metrics-atom update :peer-mesh-chunk-handlers dissoc req-id)
                                             (let [prev (swap-prev! peer-atom assoc :chunk-timer nil)]
                                               (when-let [t (:chunk-timer prev)]
                                                 (js/clearTimeout t))))
                             fail-peer! (fn [reason]
                                          (let [prev (swap-prev! peer-atom assoc :settled? true)]
                                            (when-not (:settled? prev)
                                              (cleanup-peer!)
                                              (try-peer! (inc idx) reason))))
                             send-chunk! (fn send-chunk! [offset length timeout-ms retried?]
                                           (when (and (not (:settled? @overall-atom)) (not (:settled? @peer-atom)))
                                             (when-let [t (:chunk-timer @peer-atom)]
                                               (js/clearTimeout t))
                                             (swap! peer-atom assoc :chunk-timer
                                                    (js/setTimeout
                                                     (fn []
                                                       (if (and (not (:settled? @overall-atom)) (not (:settled? @peer-atom)) (not retried?))
                                                         (send-chunk! offset length chunk-ms true)
                                                         (fail-peer! :mesh-chunk-timeout)))
                                                     timeout-ms))
                                             (try
                                               (let [req (state-root/build-mesh-chunk-request cid offset length req-id)]
                                                 (api/send! peer-node (incident/encode-peer-mesh-frame req) ch-id))
                                               (catch :default _
                                                 (fail-peer! :mesh-send-failed)))))
                             on-res (fn [res]
                                      (when (and (not (:settled? @overall-atom))
                                                 (not (:settled? @peer-atom))
                                                 (= req-id (:req-id res)))
                                        (let [step (state-root/reduce-mesh-chunk-response (:asm @peer-atom) res)]
                                          (cond
                                            (not (:ok? step))
                                            (fail-peer! (err-or step :mesh-chunk-error))

                                            (:done? step)
                                            (let [prev (swap-prev! peer-atom assoc :settled? true)]
                                              (when-not (:settled? prev)
                                                (cleanup-peer!)
                                                (finish! {:ok? true :bytes (:bytes step) :source :mesh :peer peer-hex})))

                                            :else
                                            (do
                                              (swap! peer-atom assoc :asm (:state step))
                                              (send-chunk! (get-in step [:next-req :offset])
                                                           (get-in step [:next-req :length])
                                                           chunk-ms
                                                           false))))))]
                         (swap! runtime-metrics-atom update :peer-mesh-chunk-handlers assoc req-id on-res)
                         (send-chunk! 0 chunk-bytes probe-ms false)))))]
             (swap! overall-atom assoc :timer (js/setTimeout #(finish! {:ok? false :reason :mesh-total-timeout}) total-ms))
             (try-peer! 0 nil)))))

     (defn- query-node-peer-validators-chain-state!
       "Queries connected validator peers over the persistent in-band `peer-conns` mesh
        for signed chain-state snapshots of `target-pubkey` with `nonce` (`P-NET-1`).
        Invokes `(cb snapshots-vec)` within `timeout-ms` (default 800ms)."
       [vnode target-pubkey nonce timeout-ms cb]
       (let [w-atom (:peer-snapshot-waiters vnode)
             open-conns (incident/open-peer-conns-for-query (:peer-conns vnode))]
         (if-not (and target-pubkey w-atom (seq open-conns))
           (cb [])
           (let [n-str (str (or nonce ""))
                 k [target-pubkey n-str]
                 q-atom (id-shared/make-io-cell {:snaps [] :settled? false :timer-id nil})
                 finish! (fn []
                           (let [prev (swap-prev! q-atom assoc :settled? true :timer-id nil)]
                             (when-not (:settled? prev)
                               (when-let [t (:timer-id prev)] (js/clearTimeout t))
                               (swap! w-atom dissoc k)
                               (cb (:snaps prev)))))
                 payload (server-shared/encode-peer-chain-state-query target-pubkey n-str)]
             (swap! w-atom assoc k {:add-snap! (fn [s] (:snaps (swap! q-atom update :snaps conj s)))
                                    :done-fn finish!
                                    :target-count (count open-conns)})
             (swap! q-atom assoc :timer-id (js/setTimeout finish! (schema/long0 timeout-ms 800)))
             (incident/send-peer-chain-state-queries! open-conns payload api/send! core-mesh/conn-channel-id)))))

     (defn- fetch-node-peer-http-snapshot!
       [node target-pubkey nonce cb]
       (let [{:keys [ip http-port]} (incident/resolve-peer-http-snapshot-target node)]
         (if-not (and ip http-port target-pubkey)
           (cb nil)
           (let [settled? (id-shared/make-io-cell false)
                 done! (fn [v] (when (compare-and-set! settled? false true) (cb v)))
                 path (incident/build-peer-chain-state-path target-pubkey nonce js/encodeURIComponent)
                 req (.request node-http
                               #js {:hostname ip
                                    :port (long http-port)
                                    :path path
                                    :method "GET"
                                    :timeout 1200}
                               (fn [res]
                                 (if (not= 200 (.-statusCode res))
                                   (do (.resume res) (done! nil))
                                   (let [chunks #js []]
                                     (.on res "data" (fn [c] (.push chunks c)))
                                     (.on res "end"
                                          (fn []
                                            (try
                                              (let [txt (.toString (.concat js/Buffer chunks) "utf8")
                                                    parsed (js->clj (js/JSON.parse txt))]
                                                (done! (incident/extract-first-verified-snapshot (get parsed "snapshots" []))))
                                              (catch :default _ (done! nil)))))
                                     (.on res "error" (fn [_] (done! nil)))))))]
             (.on req "timeout" (fn [] (.destroy req) (done! nil)))
             (.on req "error" (fn [_] (done! nil)))
             (.end req)))))

     (defn fetch-node-validator-chain-state-snapshots!
       "Internal helper."
       [rt target-pubkey nonce opts cb]
       (let [vnode (:validator-node rt)
             local-snap (when (and vnode target-pubkey)
                          (try
                            (let [st @(:state-atom vnode)
                                  vid (:identity vnode)]
                              (when (and (map? st) (seq st))
                                (core-mesh/build-validator-chain-state-snapshot st vid target-pubkey nonce)))
                            (catch :default _ nil)))]
         (if (:local-only? opts)
           (cb (if local-snap [local-snap] []))
           (query-node-peer-validators-chain-state!
            vnode target-pubkey nonce 800
            (fn [mesh-raw-snaps]
              (let [mesh-snaps (vec (keep relay/normalize-verified-chain-state-snapshot mesh-raw-snaps))
                    base-snaps (cond-> []
                                 local-snap (conj local-snap)
                                 (seq mesh-snaps) (into mesh-snaps))
                    seen-pks (incident/collect-seen-validator-pks base-snaps)
                    all-nodes (merge (get-in (:config vnode) [:cluster :nodes] {})
                                     (get-in (:config rt) [:cluster :nodes] {}))
                    rem-http-nodes (incident/collect-remaining-snapshot-peers all-nodes seen-pks)]
                (if (or (>= (count seen-pks) 4) (empty? rem-http-nodes))
                  (cb base-snaps)
                  (let [acc-atom (id-shared/make-io-cell {:rem (count rem-http-nodes) :snaps base-snaps})]
                    (doseq [n rem-http-nodes]
                      (fetch-node-peer-http-snapshot!
                       n target-pubkey nonce
                       (fn [s]
                         (let [st' (swap! acc-atom
                                          (fn [m]
                                            (cond-> (update m :rem dec)
                                              s (update :snaps conj s))))]
                           (when (zero? (:rem st'))
                             (cb (:snaps st')))))))))))))))

     (defn collect-published-telemetry-digests
       "Reads all replicated `telemetry/*/digest.edn` blobs from the local infra subnet instance,
        resolving cold on-disk blobs via `resolve-cid-blob!` when not resident in hot memory."
       [rt inst now-ms]
       (let [pointers (core-record/state-all-pointers (:data inst))
             blobs (get-in inst [:data :blobs :entries] {})]
         (reduce-kv
          (fn [acc [_ path] ptr]
            (if (and (string? path)
                     (str/starts-with? path "telemetry/")
                     (str/ends-with? path "/digest.edn"))
              (let [cid (:pointer/target ptr)
                    hot-blob (get blobs cid)
                    bs (or (:bytes hot-blob)
                           (:blob/bytes hot-blob)
                           (when (and rt cid)
                             (let [r (resolve-cid-blob! rt cid now-ms)]
                               (when (:ok? r)
                                 (or (get-in r [:blob :blob/bytes])
                                     (get-in r [:blob :bytes]))))))]
                (if bs
                  (let [parsed (try
                                 (edn/read-string (fressian/bytes->utf8 bs))
                                 (catch :default _ nil))]
                    (if (map? parsed) (conj acc parsed) acc))
                  acc))
              acc))
          []
          pointers)))

     (defn acquire-full-node-lock!
       "OS-atomic `serve.lock` guard for Full Node startup (BIP-022 Stage B Row 10)."
       [state-dir]
       (node-shell/acquire-node-serve-lock! state-dir {:runtime "full-node" :timestamp-ms (.now js/Date)}))

     (defn apply-startup-cold-root-recovery!
       "BIP-024 §2.5 (F4): Loads a Cold-Root Emergency Recovery bundle by `--cold-root-recovery-cid`
        from `<state-dir>/blobs/<cid>` or `<state-dir>/recovery/<cid>.fressian`, verifies SHA-256 == CID
        and Root Association signatures, and applies it to `state-atom`."
       [state-atom state-dir recovery-cid cfg]
       (when (and recovery-cid (not (str/blank? (str recovery-cid))))
         (let [norm-cid (str/lower-case (str/trim (str recovery-cid)))
               sdir (str (or state-dir "data"))
               candidates [(.join node-path sdir "blobs" norm-cid)
                           (.join node-path sdir "recovery" (str norm-cid ".fressian"))
                           (.join node-path sdir "recovery" norm-cid)]
               found (first (filter #(.existsSync node-fs %) candidates))
               raw-bytes (when found (js/Uint8Array. (.readFileSync node-fs found)))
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
                   (fx/record-diag st (err-or r :cold-root-recovery-rejected)))
                 r]))))))

     (defn verify-full-node-boot-trusted-root!
       "Verifies `:trusted-root-anchors` at Node.js full/infra-node boot (`W2.1`), failing closed with
        counted `:trusted-root-manifest-unavailable` / `:untrusted-witness-committee` and `.lkg` retention."
       ([] (verify-full-node-boot-trusted-root! {}))
       ([cfg] (node-shell/verify-node-boot-trusted-root! cfg "bitecho-full-node.cjs.lkg")))

     (defn node-append-service-gateway-wal!
       "Internal helper."
       [state-dir effects]
       (when-let [payload (incident/format-service-gateway-wal-payload state-dir effects)]
         (node-shell/append-service-gateway-wal-str! state-dir payload)))

     (defn install-graceful-shutdown!
       "BIP-025 §4.4 5s hard-exit watchdog + SIGTERM/SIGINT graceful shutdown installer."
       [{:keys [mark-shutting-down? on-pre-stop! on-stop! on-exit!]}]
       (let [env-ms (fn [k d]
                      (let [raw (aget (.-env js/process) k)
                            parsed (if raw (js/parseInt raw 10) 0)]
                        (if (pos-parsed? parsed) (long parsed) d)))
             watchdog-ms (env-ms "BITECHO_SHUTDOWN_WATCHDOG_MS" 5000)
             hang-ms (env-ms "BITECHO_TEST_HANG_SHUTDOWN_MS" 0)
             shutdown! (fn []
                         (when-not (:graceful-shutdown-started? (swap-prev! runtime-metrics-atom assoc :graceful-shutdown-started? true))
                           (when mark-shutting-down?
                             (swap! runtime-metrics-atom status-core/transition-full-node-runtime-metrics {:type :mark-shutting-down}))
                           (let [wd (js/setTimeout
                                     (fn []
                                       (try-nil #(.write (.-stderr js/process)
                                                         (str (.stringify js/JSON #js {:event "diagnose" :reason "shutdown-watchdog-forced-exit" :timeout_ms watchdog-ms}) "\n")))
                                       (.exit js/process 124))
                                     watchdog-ms)
                                 pre-p (if (pos? hang-ms)
                                         (js/Promise. (fn [resolve _] (js/setTimeout #(resolve true) hang-ms)))
                                         (js/Promise.resolve true))]
                             (-> pre-p
                                 (.then (fn [_] (if on-pre-stop! (on-pre-stop!) true)))
                                 (.then (fn [_]
                                          (when on-stop! (on-stop!))
                                          (js/clearTimeout wd)
                                          (.exit js/process 0)))))))]
         (when on-exit! (.on js/process "exit" (fn [_] (on-exit!))))
         (.on js/process "SIGTERM" shutdown!)
         (.on js/process "SIGINT" shutdown!)))

     (defn read-config-file-or-exit!
       "Internal helper."
       [config-file]
       (when-not (and config-file (.existsSync node-fs config-file))
         (.write (.-stderr js/process) (str "Error: config file not found: " config-file "\n"))
         (.exit js/process 1))
       (try
         (edn/read-string (.readFileSync node-fs config-file "utf8"))
         (catch :default e
           (.write (.-stderr js/process) (str "Error: failed to parse EDN in " config-file ": " (.-message e) "\n"))
           (.exit js/process 1))))

     (defn cmd-validate-config!
       "Internal helper."
       [config-file]
       (let [cfg (read-config-file-or-exit! config-file)
             res (core-mesh/validate-node-config cfg)]
         (if (:valid? res)
           (do
             (println (str "Config valid: " config-file))
             (.exit js/process 0))
           (do
             (.write (.-stderr js/process) (str "Config invalid: " (:error res) "\n"))
             (.exit js/process 1)))))

     (defn cmd-gen-keypair!
       "Internal helper."
       [output-file]
       (let [kp (crypto/generate-keypair)
             pub-hex (str/lower-case (kp->pk-hex kp))
             priv-hex (str/lower-case (basalt/bytes->hex (kp->sk kp)))
             kp-map {:pubkey-hex pub-hex :privkey-hex priv-hex}]
         (if output-file
           (do
             (node-shell/atomic-write-file! output-file (pr-str kp-map) 0600)
             (println (str "Wrote keypair to " output-file))
             (println (str "Ed25519 Pubkey: " pub-hex)))
           (do
             (println (str "Ed25519 Pubkey: " pub-hex))
             (println "Pass an output file path (e.g. bitecho gen-keypair <path>) to persist private key securely with 0600 permissions.")))))

     (defn cmd-provision-mldsa65!
       "Idempotent headless ML-DSA-65 provisioning verb (`provision-mldsa65` / `rotate-identity`)
        for fleet nodes already running `keystore.enc.edn` (`0600`). Accepts `--identity-dir <dir>`
        (or `--state-dir <dir>` -> `<state-dir>/identity`) and `--keystore-passphrase-file <path>`
        (or `BITECHO_KEYSTORE_PASSPHRASE`). Emits scriptable JSON to stdout and fails closed on errors."
       [argv]
       (let [v (vec (or argv []))
             flag-val (fn [flag]
                        (let [idx (.indexOf v flag)]
                          (when (and (>= idx 0) (< (inc idx) (count v)))
                            (nth v (inc idx)))))
             id-dir (or (flag-val "--identity-dir")
                        (when-let [sd (flag-val "--state-dir")]
                          (.join node-path sd "identity")))
             fail! (fn [err detail]
                     (println (js/JSON.stringify
                               (clj->js (cond-> {:ok false :error (name err)}
                                          detail (assoc :detail detail)))))
                     (.exit js/process 1))]
         (when (str/blank? (str id-dir))
           (fail! :missing-identity-dir "Pass --identity-dir <dir> or --state-dir <dir>"))
         (let [enc-file (.join node-path id-dir "keystore.enc.edn")
               {:keys [passphrase]} (resolve-full-node-keystore-passphrase! nil)]
           (when-not (.existsSync node-fs enc-file)
             (fail! :keystore-not-found (str "Missing encrypted keystore: " enc-file)))
           (when (str/blank? (str passphrase))
             (fail! :keystore-unlock-failed "Missing passphrase (pass --keystore-passphrase-file or set BITECHO_KEYSTORE_PASSPHRASE)"))
           (let [ks-map (try (edn/read-string (.readFileSync node-fs enc-file "utf8"))
                             (catch :default e
                               (fail! :invalid-keystore-format (.-message e))))
                 res (kp/provision-keystore-mldsa65 {:keystore-map ks-map
                                                     :passphrase passphrase
                                                     :now-ms (.now js/Date)})]
             (when-not (:ok? res)
               (fail! (err-or res :mldsa65-provision-failed) (get-in res [:diagnose :detail])))
             (when (:modified? res)
               (node-shell/atomic-write-file! enc-file (pr-str (:keystore-map res)) 0600)
               ;; Re-read from disk to confirm atomic write integrity fail-closed
               (let [disk-ks (try (edn/read-string (.readFileSync node-fs enc-file "utf8"))
                                  (catch :default _ nil))
                     disk-open (when (map? disk-ks) (kp/open-keystore-edn disk-ks passphrase))
                     disk-dsa (when (:ok? disk-open) (kp/open-keystore-mldsa65 disk-open))]
                 (when-not (and (:ok? disk-open) (:ok? disk-dsa) (:present? disk-dsa)
                                (= (:principal-id res) (:principal-id disk-dsa)))
                   (fail! :keystore-disk-verify-failed "On-disk verification failed after atomic write"))))
             (println (js/JSON.stringify
                       (clj->js {:ok true
                                 :already_provisioned (boolean (:already-provisioned? res))
                                 :ed25519_pubkey_hex (:ed25519-pubkey-hex res)
                                 :principal_id (:principal-id res)
                                 :sig_alg (:sig-alg res)
                                 :mldsa65_pubkey_hex (:mldsa65-pubkey-hex res)
                                 :keystore_path enc-file
                                 :keystore_security_tier "encrypted-keystore-0600"})))))))

     (defn parse-infra-cli-config
       "Internal helper."
       [argv]
       (let [second-arg (second argv)
             base-cfg (if (and second-arg (not (str/starts-with? second-arg "--")) (.existsSync node-fs second-arg))
                        (edn/read-string (.readFileSync node-fs second-arg "utf8"))
                        {:http {:enabled? true :bind-ip "127.0.0.1" :http-port 18080 :redirect-http-to-https? false}})
             flag-val (fn [flag]
                        (let [idx (.indexOf argv flag)]
                          (when (and (>= idx 0) (< (inc idx) (count argv)))
                            (nth argv (inc idx)))))
             node-id (flag-val "--node-id")
             state-dir (flag-val "--state-dir")
             http-port (flag-val "--http-port")
             https-port (flag-val "--https-port")
             dns-port (flag-val "--dns-port")
             smtp-port (flag-val "--smtp-port")
             seed-genesis-policy-path (flag-val "--seed-genesis-policy")
             strict-policy-boot? (boolean (some #{"--strict-policy-boot"} argv))
             pqc-flags (server-shared/parse-window1-pqc-cli-flags argv)
             storage-rpc-flags (transport-rpc/parse-storage-rpc-cli-flags argv)
             svc-gw-flags (service-gw/parse-service-gateway-cli-flags argv)
             cfg (cond-> (merge base-cfg pqc-flags storage-rpc-flags svc-gw-flags)
                   strict-policy-boot? (assoc :strict-policy-boot? true)
                   seed-genesis-policy-path (assoc :seed-genesis-policy-path seed-genesis-policy-path)
                   node-id (assoc :node/id (keyword node-id))
                   state-dir (assoc :state-dir state-dir)
                   http-port (assoc-in [:http :http-port] (js/parseInt http-port 10))
                   https-port (assoc-in [:http :https-port] (js/parseInt https-port 10))
                   dns-port (assoc-in [:dns :port] (js/parseInt dns-port 10))
                   smtp-port (assoc-in [:smtp :port] (js/parseInt smtp-port 10)))]
         (transport-rpc/resolve-storage-metering-policy cfg)
         (service-gw/resolve-native-datalog-gateway-policy cfg)
         (let [cs-pol (cell-shadow/resolve-config-cell-shadow-policy cfg)]
           (when-not (:ok? cs-pol)
             (throw (ex-info (str "Invalid cell-shadow policy: " (name (err-or cs-pol :invalid-cell-shadow-policy))) cs-pol))))
         cfg))

     (defn cmd-check-pointer!
       "Verifies a signed `config/<network>/active.edn` pointer file (and optional `:host-target` schema)
        per BIP-011 `P-HOST-2` / `P-HOST-6`."
       [pointer-file]
       (let [ptr (read-config-file-or-exit! pointer-file)
             v (state-root/verify-config-pointer {:active-config-seq 0} ptr)
             ht (:host-target ptr)
             ht-v (if ht (validate-host-target ht) {:ok? true :errors []})
             ok? (and (:ok? v) (:ok? ht-v))]
         (println (js/JSON.stringify
                   (clj->js {:ok ok?
                             :version config/version
                             :pointer_seq (:seq ptr)
                             :code_target_cid (:code-target-cid ptr)
                             :host_target_valid (:ok? ht-v)
                             :system_merkle_root (or (:system-merkle-root ptr) (:system-merkle-root ht))
                             :error (or (:error v) (first (:errors ht-v)))})))
         (when-not ok?
           (.exit js/process 1))))

     (defn cmd-attest-root!
       "Recomputes the P-HOST-5 3-subtree system Merkle root from a manifest EDN file (or emits a
        local runtime attestation manifest when no path is provided).
        F-SADV1-1 (BIP-013): fails closed with `invalid-manifest-missing-layers` (exit 1) when
        `:layers` is missing/non-map or any of `:os-subtree`/`:runtime-subtree`/`:app-subtree` is empty."
       [manifest-file]
       (let [manifest (if (and manifest-file (.existsSync node-fs manifest-file))
                        (try
                          (edn/read-string (.readFileSync node-fs manifest-file "utf8"))
                          (catch :default _ nil))
                        (build-system-merkle-manifest
                         {:arch (case (.-arch js/process)
                                  "x64" "amd64"
                                  "arm64" "arm64"
                                  (str (.-arch js/process)))
                          :os-packages [{:atom "sys-apps/openrc" :version "openrc" :cid (deploy/sha256-hex "openrc")}]
                          :runtimes [{:name "nodejs" :version (.-version js/process) :cid (deploy/sha256-hex (.-version js/process))}]
                          :app-artifacts [{:artifact "bitecho-full-node.cjs" :version config/version :cid (deploy/sha256-hex config/version)}]}))
             validation (validate-attestation-manifest manifest)]
         (if-not (:ok? validation)
           (do
             (println (js/JSON.stringify
                       (clj->js {:ok false
                                 :version config/version
                                 :error (:error validation)
                                 :missing_layers (mapv name (:missing-layers validation))})))
             (.exit js/process 1))
           (let [recomputed (compute-system-merkle-root manifest)]
             (println (js/JSON.stringify
                       (clj->js {:ok true
                                 :version config/version
                                 :arch (:arch manifest)
                                 :system_merkle_root (:system-merkle-root recomputed)
                                 :subtree_roots (:subtree-roots recomputed)})))))))

     (defn extract-cold-root-recovery-cid
       "Internal helper."
       [argv]
       (let [idx (.indexOf argv "--cold-root-recovery-cid")]
         (when (and (>= idx 0) (< (inc idx) (count argv)))
           (nth argv (inc idx)))))

     (defn verify-atomic-fs-roundtrip-async!
       "BIP-048 §5.2 :advanced FS smoke check: exercises BOTH `node-shell/atomic-write-file!`
        and `node-shell/atomic-write-file-async!` in a temporary directory and cleans up."
       [cb]
       (let [^js fs node-fs
             ^js path node-path
             base-tmp (or (when-let [e (.-env js/process)] (gobj/get e "TMPDIR")) "/tmp")
             tmp-dir (.mkdtempSync fs (.join path base-tmp "bitecho-selftest-"))
             sync-dest (.join path tmp-dir "sync" "probe.txt")
             async-dest (.join path tmp-dir "async" "probe.txt")
             sync-ok? (try
                        (node-shell/atomic-write-file! sync-dest "sync-probe-v1" 0600)
                        (= "sync-probe-v1" (.readFileSync fs sync-dest "utf8"))
                        (catch :default _ false))
             cleanup! (fn []
                        (try
                          (.rmSync fs tmp-dir #js {:recursive true :force true})
                          (catch :default _ nil)))]
         (-> (node-shell/atomic-write-file-async! async-dest "async-probe-v1" 0600)
             (.then (fn [_]
                      (let [async-ok? (try
                                        (= "async-probe-v1" (.readFileSync fs async-dest "utf8"))
                                        (catch :default _ false))]
                        (cleanup!)
                        (cb {:sync_atomic_write_ok sync-ok?
                             :async_atomic_write_ok async-ok?}))))
             (.catch (fn [_]
                       (cleanup!)
                       (cb {:sync_atomic_write_ok sync-ok?
                            :async_atomic_write_ok false}))))))

     (defn cmd-genesis-reset!
       "Offline Option B storage-preserving genesis reset snapshot transform (`GATE-C2A`)."
       [args]
       (server-shared/run-genesis-reset-cli!
        args
        {:read-file! #(let [b (.readFileSync node-fs %)] [(buf->u8 b) (.toString b "utf8")])
         :write-file! #(node-shell/atomic-write-file! %1 (u8->buf %2) 0600)
         :emit! #(println (js/JSON.stringify (clj->js %)))
         :exit! #(.exit js/process %)
         :apply-fn deploy/apply-option-b-genesis-reset-snapshot
         :sanitize-fn state-root/sanitize-state-root-for-persistence}))))
