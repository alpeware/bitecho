(ns bitecho.shell.jvm-state-and-rollout-test
  "Canonical domain test suite: JVM state diet, Gentoo host and unified rollout, and storage/state wave regressions."
  (:require [bitecho.cap.updater :as deploy]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.fressian :as fressian]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.primitive.principal :as principal]
            [bitecho.schema :as schema]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node :as light-shell]
            [bitecho.state-machine :as sm]
            [bitecho.streamlet.core :as streamlet]
            [bitecho.test-envelope-helpers :as env2-h]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.set :as set]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Section: bip027_wave_b
;; =============================================================================

(defn- make-test-node
  ([] (make-test-node {}))
  ([opts]
   (let [kp (crypto/generate-keypair)
         pk-hex (fressian/bytes->hex (:public-key kp))
         st (-> (hub-pers/init-light-state {:pubkey-hex pk-hex}
                                           (merge {:subnet-id "devnet.bitecho.org"
                                                   :economy-enabled? true
                                                   :burn-floor 0}
                                                  opts))
                (assoc :epoch 100
                       :account {:balance 50000 :spendable 50000 :seq 0 :deps []}))]
     {:state st
      :pubkey pk-hex
      :privkey (:private-key kp)})))

;; ---------------------------------------------------------------------------
;; S6.1 — Cmd-file offer/accept handshake (zero counter-offers, zero burn loop)
;; ---------------------------------------------------------------------------

(deftest s6-1-cmd-file-offer-accept-completes-handshake-test
  (testing "cmd-file offer with action=accept transitions pending offer to open with zero counter-offers"
    (let [alice (make-test-node)
          bob (make-test-node)
          offer-res (hub-dispatch/handle-command (:state alice)
                                                 {"cmd" "offer"
                                                  "callee" (:pubkey bob)
                                                  "price" 0
                                                  "burn" 500}
                                                 (:privkey alice))
          sid (hub-common/fx-reply offer-res "session_id")
          _ (is (true? (hub-common/fx-reply offer-res "ok")))
          _ (is (string? sid))
          ;; Deliver offer gossip envelope to Bob
          offer-gossip (env2-h/upgrade-env (last (hub-common/fx-envelopes offer-res)) (:privkey alice))
          bob-recv (hub-dispatch/handle-wire-payload (:state bob)
                                                     (fressian/encode-wire offer-gossip)
                                                     (:privkey bob))
          _ (is (contains? (get-in bob-recv [:state :pending-offers]) sid)
                "Bob must have Alice's offer in :pending-offers")
          ;; Bob accepts using the cmd-file syntax: {"cmd":"offer","action":"accept","peer":<alice>}
          bob-acc (hub-dispatch/handle-command (:state bob-recv)
                                               {"cmd" "offer"
                                                "action" "accept"
                                                "peer" (:pubkey alice)}
                                               (:privkey bob))
          bob-sess (get-in bob-acc [:state :sessions sid])]
      (is (true? (hub-common/fx-reply bob-acc "ok"))
          (str "Expected ok accept response, got: " (hub-common/fx-reply bob-acc)))
      (is (= "open" (hub-common/fx-reply bob-acc "state")))
      (is (= "open" (:state bob-sess)))
      (is (= 1 (count (get-in bob-acc [:state :sessions])))
          "Must have exactly 1 session on Bob (zero counter-offers)")
      ;; Deliver Bob's accept envelope back to Alice
      (let [acc-env (env2-h/upgrade-env (first (hub-common/fx-envelopes bob-acc)) (:privkey bob))
            alice-recv (hub-dispatch/handle-wire-payload (:state offer-res)
                                                         (fressian/encode-wire acc-env)
                                                         (:privkey alice))
            alice-sess (get-in alice-recv [:state :sessions sid])]
        (is (= "open" (:state alice-sess)))
        (is (= 1 (count (get-in alice-recv [:state :sessions])))
            "Must have exactly 1 session on Alice (zero counter-offers)"))))

  (testing "Unknown action on cmd=offer fails loudly with zero burn and zero counter-offers (generative)"
    (let [gen-bad-action (gen/such-that #(not (contains? #{"" "offer" "create" "accept"}
                                                         (str/lower-case (str/trim %))))
                                        gen/string-alphanumeric)
          res (tc/quick-check
               30
               (prop/for-all [bad-action gen-bad-action]
                             (let [alice (make-test-node)
                                   bob (make-test-node)
                                   out (hub-dispatch/handle-command (:state alice)
                                                                    {"cmd" "offer"
                                                                     "action" bad-action
                                                                     "peer" (:pubkey bob)
                                                                     "burn" 500}
                                                                    (:privkey alice))]
                               (and (false? (hub-common/fx-reply out "ok"))
                                    (= "invalid-offer-action" (hub-common/fx-reply out "error"))
                                    (empty? (hub-common/fx-envelopes out))
                                    (= 50000 (get-in out [:state :account :spendable]))
                                    (pos? (long (get-in out [:state :diagnostics :invalid-offer-action] 0)))))))]
      (is (:pass? res) (pr-str res)))))

;; ---------------------------------------------------------------------------
;; S6.2 — ctl offer --wait-open-ms ground-truth reporting & HTTP timeout sizing
;; ---------------------------------------------------------------------------

(deftest s6-2-ctl-wait-open-timeout-and-ground-truth-test
  (testing "compute-ctl-request-timeout-ms scales above wait_open_ms for offer/connect/rendezvous-offer"
    (let [res (tc/quick-check
               40
               (prop/for-all [verb (gen/elements ["offer" "connect" "rendezvous-offer"])
                              wait-ms (gen/choose 1 120000)]
                             (let [t (schema/compute-ctl-request-timeout-ms verb {"cmd" verb "wait_open_ms" wait-ms})]
                               (>= t (+ wait-ms 5000)))))]
      (is (:pass? res) (pr-str res)))
    (is (= 10000 (schema/compute-ctl-request-timeout-ms "status" {"cmd" "status"})))
    (is (= 60000 (schema/compute-ctl-request-timeout-ms "artifact-put" {"cmd" "artifact-put"}))))

  (testing "evaluate-wait-open-outcome distinguishes open vs protocol timeout vs unobserved control channel"
    (let [open-res (schema/evaluate-wait-open-outcome {"ok" true "session_id" "s1" "state" "offered"} "open" false)
          to-res (schema/evaluate-wait-open-outcome {"ok" true "session_id" "s1" "state" "offered"} "offered" true)
          unobs-res (schema/control-channel-unobserved-response 15000)]
      (is (and (= "open" (get open-res "state"))
               (false? (get open-res "wait_timed_out"))
               (= "offered" (get to-res "state"))
               (true? (get to-res "wait_timed_out"))
               (false? (get unobs-res "ok"))
               (= "control-channel-unobserved" (get unobs-res "error"))))
      (is (true? (get unobs-res "outcome_unobserved"))))))

;; ---------------------------------------------------------------------------
;; S6.3 — Startup --subscribe-subnets flags take effect or fail loudly
;; ---------------------------------------------------------------------------

(deftest s6-3-startup-subscribe-subnets-test
  (testing "Fresh init-light-state honors :subscribe-subnets and surfaces them in status"
    (let [node (make-test-node {:subscribe-subnets "hive/poc,chat/simon-nexus-axiom"})
          status-res (hub-dispatch/handle-command (:state node) {"cmd" "status"} (:privkey node))
          subs (set (hub-common/fx-reply status-res "subscribed_subnets"))]
      (is (contains? subs "hive/poc"))
      (is (contains? subs "chat/simon-nexus-axiom"))))

  (testing "Explicit blank/malformed --subscribe-subnets emits counted startup diagnostic (no silent no-op)"
    (let [node (make-test-node {:subscribe-subnets " , , "})
          rec (hub-dispatch/reconcile-startup-subnet-id (:state node) nil " , , ")]
      (is (and (pos? (long (get-in node [:state :diagnostics :subscribe-subnets-invalid] 0)))
               (pos? (long (get-in rec [:state :diagnostics :subscribe-subnets-invalid] 0)))
               (some #(= :subscribe-subnets-invalid (:reason %)) (:effects rec))))))

  (testing "JVM light-node parse-light-node-args extracts --subscribe-subnets"
    (let [opts (light-shell/parse-light-node-args ["serve" "--subscribe-subnets" "hive/poc,bitecho.org/dev"])]
      (is (= "hive/poc,bitecho.org/dev" (:subscribe-subnets opts))))))

;; ---------------------------------------------------------------------------
;; S6.5 — ctl petname-set accepts --petname / --name / --nickname + documented reason
;; ---------------------------------------------------------------------------

(deftest s6-5-petname-set-flags-and-validation-reason-test
  (testing "CLI parser and core accept --petname, --name, and --nickname identically (generative)"
    (let [gen-pname (gen/such-that #(and (pos? (count %))
                                         (<= (count %) 24)
                                         (schema/valid-petname? %))
                                   gen/string-alphanumeric)
          res (tc/quick-check
               30
               (prop/for-all [flag (gen/elements ["--petname" "--name" "--nickname"])
                              pname gen-pname]
                             (let [node (make-test-node)
                                   peer (make-test-node)
                                   cmd-map (light-shell/build-one-shot-cmd-map "petname-set" [flag pname "--pubkey" (:pubkey peer)])
                                   out (hub-dispatch/handle-command (:state node) cmd-map (:privkey node))]
                               (and (true? (hub-common/fx-reply out "ok"))
                                    (= (str/lower-case pname) (hub-common/fx-reply out "petname"))))))]
      (is (:pass? res) (pr-str res))))

  (testing "Direct cmd-map with 'nickname' key works and invalid petname returns documented reason"
    (let [node (make-test-node)
          peer (make-test-node)
          ok-res (hub-dispatch/handle-command (:state node)
                                              {"cmd" "petname-set" "nickname" "lumen" "pubkey" (:pubkey peer)}
                                              (:privkey node))
          bad-res (hub-dispatch/handle-command (:state node)
                                               {"cmd" "petname-set" "nickname" "bad name!" "pubkey" (:pubkey peer)}
                                               (:privkey node))]
      (is (and (true? (hub-common/fx-reply ok-res "ok"))
               (= "lumen" (hub-common/fx-reply ok-res "petname"))
               (false? (hub-common/fx-reply bad-res "ok"))
               (= "invalid-petname" (hub-common/fx-reply bad-res "error"))
               (string? (hub-common/fx-reply bad-res "reason"))))
      (is (str/includes? (hub-common/fx-reply bad-res "reason") "1-64")))))

;; ---------------------------------------------------------------------------
;; S6.6 — One-command agent provisioning script exists and passes syntax check
;; ---------------------------------------------------------------------------

(deftest s6-6-provision-script-exists-test
  (testing "scripts/provision-agent-node.sh exists and is executable"
    (let [f (io/file "scripts/provision-agent-node.sh")]
      (is (.exists f))
      (is (.canExecute f)))))

;; ---------------------------------------------------------------------------
;; S6.7 — Browser default relay pool & subscribed broadcast delivery
;; ---------------------------------------------------------------------------

(deftest s6-7-browser-broadcast-delivery-and-relay-defaults-test
  (testing "select-browser-relay-urls defaults to devnet relay pool when no explicit relay-url is provided"
    (let [defaults (browser/select-browser-relay-urls nil)
          explicit (browser/select-browser-relay-urls "https://custom.example/relay/v1")]
      (is (and (= 3 (count defaults))
               (some #(str/includes? % "ns1.bitecho.org") defaults)
               (= ["https://custom.example/relay/v1"] explicit)))))

  (testing "Subscribed broadcast envelope is delivered into :broadcast-inbox with zero drops"
    (let [sender (make-test-node {:subscribe-subnets "chat/simon-nexus-axiom"})
          receiver (make-test-node {:subscribe-subnets "chat/simon-nexus-axiom"})
          bcast-res (hub-dispatch/handle-command (:state sender)
                                                 {"cmd" "broadcast"
                                                  "subnet_id" "chat/simon-nexus-axiom"
                                                  "text" "hello browser circle"}
                                                 (:privkey sender))
          env (env2-h/upgrade-env (first (hub-common/fx-envelopes bcast-res)) (:privkey sender))
          recv-res (hub-dispatch/handle-wire-payload (:state receiver)
                                                     (fressian/encode-wire env)
                                                     (:privkey receiver))]
      (is (and (= 1 (count (get-in recv-res [:state :broadcast-inbox])))
               (= "hello browser circle" (:text (first (get-in recv-res [:state :broadcast-inbox]))))
               (= "chat/simon-nexus-axiom" (:subnet-id (first (get-in recv-res [:state :broadcast-inbox])))))))))

;; ---------------------------------------------------------------------------
;; S6.8 — Web app reuses existing open session (zero extra channel-opened)
;; ---------------------------------------------------------------------------

(deftest s6-8-browser-reuses-open-session-test
  (testing "find-reusable-open-session returns open session with :tx-key and ignores offered/closed/keyless sessions"
    (let [pk-a "302a300506032b6570032100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          pk-b "302a300506032b6570032100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
          sessions {"s-offered" {:session-id "s-offered" :peer pk-a :state "offered" :epoch 10}
                    "s-open-1"  {:session-id "s-open-1"  :peer pk-a :state "open" :epoch 11 :tx-seq 2 :tx-key (byte-array 32)}
                    "s-open-2"  {:session-id "s-open-2"  :peer pk-a :state "open" :epoch 12 :tx-seq 0 :tx-key (byte-array 32)}
                    "s-keyless" {:session-id "s-keyless" :peer pk-b :state "open" :epoch 15}}]
      (is (= "s-open-2" (browser/find-reusable-open-session sessions pk-a)))
      (is (nil? (browser/find-reusable-open-session sessions pk-b))))))

;; =============================================================================
;; Section: d37_bip011_gentoo_host_and_unified_rollout
;; =============================================================================

(def ^:private d37-pqc-deploy-auth
  (delay
    (let [prov (pqc/default-mldsa65-provider)
          mk (fn [tag]
               (let [kp (pqc/mldsa65-keygen-deterministic (crypto/sha256 (fressian/utf8->bytes tag)))]
                 {:signer-pk (:public-key kp) :signer-sk (:private-key kp)
                  :principal-id (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))}))
          s1 (mk "d37-pqc-s1")
          s2 (mk "d37-pqc-s2")
          s3 (mk "d37-pqc-s3")
          ms-desc (:descriptor (principal/build-mldsa65-multisig-descriptor 2 [(:signer-pk s1) (:signer-pk s2) (:signer-pk s3)]))
          ms-pid (:principal-id (principal/derive-principal-id :multisig-mldsa65 ms-desc))]
      {:prov prov :s1 s1 :s2 s2 :ms-desc ms-desc :ms-pid ms-pid})))

(defn- sign-pqc-config-pointer [ptr] (env2-h/sign-pqc-config-pointer @d37-pqc-deploy-auth ptr))

(defn- sample-manifest
  [arch os-pkgs runtimes apps]
  (deploy/build-system-merkle-manifest
   {:arch arch
    :stage3-cid (deploy/sha256-hex (str "stage3-" arch "-20261115"))
    :profile-cid (deploy/sha256-hex (str "default/linux/" arch "/23.0/no-multilib/hardened"))
    :os-packages os-pkgs
    :runtimes runtimes
    :app-artifacts apps}))

(def ^:private gen-arch
  (gen/elements ["amd64" "arm64"]))

(def ^:private gen-safe-token
  (gen/fmap #(str "pkg-" (Math/abs (long %))) gen/small-integer))

(def ^:private gen-os-package
  (gen/let [atom-name (gen/elements ["sys-kernel/gentoo-kernel-bin"
                                     "sys-apps/openrc"
                                     "net-misc/openssh"
                                     "sys-fs/btrfs-progs"
                                     "sys-apps/kexec-tools"
                                     "app-arch/zstd"])
            ver (gen/fmap #(str "1." (Math/abs (long %)) ".0") gen/small-integer)
            salt gen-safe-token]
    {:atom atom-name
     :version ver
     :cid (deploy/sha256-hex (str atom-name "-" ver "-" salt))}))

(def ^:private gen-runtime-entry
  (gen/let [rt-name (gen/elements ["openjdk" "nodejs"])
            ver (gen/elements ["25.0.5" "25.0.6" "22.23.5" "22.24.0"])
            salt gen-safe-token]
    {:name rt-name
     :version ver
     :cid (deploy/sha256-hex (str rt-name "-" ver "-" salt))}))

(def ^:private gen-app-entry
  (gen/let [art (gen/elements ["bitecho-full-node.cjs" "bitecho.jar"])
            ver (gen/elements ["0.23.14" "0.23.15"])
            salt gen-safe-token]
    {:artifact art
     :version ver
     :cid (deploy/sha256-hex (str art "-" ver "-" salt))}))

;; =============================================================================
;; 1. Generative Invariants (Rule 1: Strict TDD)
;; =============================================================================

(defspec ^{:doc "BIP-011 Prop 1 (P-HOST-1, P-HOST-5): 3-subtree Merkle root is deterministic across input orderings, reproducible across independent builds, and per-layer Merkle proofs verify against the root."}
  prop-system-merkle-root-deterministic-and-layer-proofs-verify 30
  (prop/for-all [arch gen-arch
                 os-pkgs (gen/not-empty (gen/vector gen-os-package 1 6))
                 runtimes (gen/not-empty (gen/vector gen-runtime-entry 1 3))
                 apps (gen/not-empty (gen/vector gen-app-entry 1 2))]
                (let [m1 (sample-manifest arch os-pkgs runtimes apps)
                      m2 (sample-manifest arch (reverse os-pkgs) (reverse runtimes) (reverse apps))
                      recomputed (deploy/compute-system-merkle-root m1)
                      os-proof (deploy/generate-layer-proof m1 :os-subtree)
                      rt-proof (deploy/generate-layer-proof m1 :runtime-subtree)
                      app-proof (deploy/generate-layer-proof m1 :app-subtree)
                      repro (deploy/verify-reproducible-builds m1 m2)
                      profile (deploy/gentoo-profile-spec arch)]
                  (and (= (:system-merkle-root m1) (:system-merkle-root m2))
                       (= (:subtree-roots m1) (:subtree-roots m2))
                       (= (:system-merkle-root m1) (:system-merkle-root recomputed))
                       (true? (:reproducible? repro))
                       (true? (:valid? (deploy/verify-layer-proof os-proof (:system-merkle-root m1))))
                       (true? (:valid? (deploy/verify-layer-proof rt-proof (:system-merkle-root m1))))
                       (true? (:valid? (deploy/verify-layer-proof app-proof (:system-merkle-root m1))))
                       (false? (:valid? (deploy/verify-layer-proof os-proof (deploy/sha256-hex "wrong-root"))))
                       (true? (:ok? (deploy/validate-profile-spec profile)))))))

(defspec ^{:doc "BIP-011 Prop 2 (P-HOST-5): A single-package change in any layer flips only that exact subtree root and localizes cleanly to the divergent subtree."}
  prop-single-package-change-localizes-to-exact-subtree 30
  (prop/for-all [arch gen-arch
                 os-pkgs (gen/not-empty (gen/vector gen-os-package 1 5))
                 runtimes (gen/not-empty (gen/vector gen-runtime-entry 1 3))
                 apps (gen/not-empty (gen/vector gen-app-entry 1 2))
                 target-layer (gen/elements [:os-subtree :runtime-subtree :app-subtree])
                 bump-salt (gen/fmap #(str "bumped-" (Math/abs (long %))) gen/small-integer)]
                (let [m-base (sample-manifest arch os-pkgs runtimes apps)
                      m-mut (case target-layer
                              :os-subtree
                              (sample-manifest
                               arch
                               (conj (vec os-pkgs)
                                     {:atom "net-misc/openssh-patch"
                                      :version "9.9_p2"
                                      :cid (deploy/sha256-hex (str "os-bump-" bump-salt))})
                               runtimes
                               apps)

                              :runtime-subtree
                              (sample-manifest
                               arch
                               os-pkgs
                               (conj (vec runtimes)
                                     {:name "openjdk-patch"
                                      :version "25.0.7"
                                      :cid (deploy/sha256-hex (str "rt-bump-" bump-salt))})
                               apps)

                              :app-subtree
                              (sample-manifest
                               arch
                               os-pkgs
                               runtimes
                               (conj (vec apps)
                                     {:artifact "bitecho-patch.cjs"
                                      :version "0.23.16"
                                      :cid (deploy/sha256-hex (str "app-bump-" bump-salt))})))
                      diff (deploy/localize-merkle-divergence m-base m-mut)
                      unchanged-layers (remove #{target-layer} [:os-subtree :runtime-subtree :app-subtree])]
                  (and (false? (:match? diff))
                       (= [target-layer] (:divergent-subtrees diff))
                       (every? #(= (get-in m-base [:subtree-roots %])
                                   (get-in m-mut [:subtree-roots %]))
                               unchanged-layers)
                       (not= (get-in m-base [:subtree-roots target-layer])
                             (get-in m-mut [:subtree-roots target-layer]))))))

(defspec ^{:doc "BIP-011 Prop 3 (P-HOST-2): On-network binhost .gpkg.tar verification fails closed with counted :diagnose on tampered bytes, unsigned metadata, or untrusted signers."}
  prop-binpkg-signature-verification-fail-closed-on-tamper-or-unsigned 25
  (prop/for-all [arch gen-arch
                 pkg-body (gen/not-empty gen/string-alphanumeric)
                 tamper-mode (gen/elements [:valid :tampered-bytes :unsigned :untrusted-signer])]
                (let [auth-kp (crypto/generate-keypair "d37-binhost-auth")
                      rogue-kp (crypto/generate-keypair "d37-binhost-rogue")
                      auth-pk (env2-h/kp->pk-hex auth-kp)
                      rogue-pk (env2-h/kp->pk-hex rogue-kp)
                      raw-bytes (fressian/utf8->bytes pkg-body)
                      cid (deploy/sha256-hex raw-bytes)
                      base-meta {:arch arch
                                 :atom "net-misc/openssh"
                                 :version "9.9_p1"
                                 :filename "openssh-9.9_p1.gpkg.tar"
                                 :sha256-cid cid
                                 :signer-pubkey auth-pk}
                      signed-meta (deploy/sign-binpkg-artifact (:private auth-kp) base-meta)
                      st {:trusted-deploy-authorities #{auth-pk} :diagnostics {}}
                      [test-meta test-bytes]
                      (case tamper-mode
                        :valid [signed-meta raw-bytes]
                        :tampered-bytes [signed-meta (fressian/utf8->bytes (str pkg-body "-corrupted"))]
                        :unsigned [(dissoc signed-meta :signature) raw-bytes]
                        :untrusted-signer [(deploy/sign-binpkg-artifact
                                            (:private rogue-kp)
                                            (assoc base-meta :signer-pubkey rogue-pk))
                                           raw-bytes])
                      res (deploy/verify-binpkg-artifact st test-meta test-bytes)]
                  (if (= tamper-mode :valid)
                    (and (true? (:ok? res))
                         (= (str "host/gentoo/binpkgs/" arch "/openssh-9.9_p1.gpkg.tar")
                            (deploy/binhost-package-path arch (:filename test-meta))))
                    (and (false? (:ok? res))
                         (some #(= :binpkg-verification-failed (:reason %)) (:effects res))
                         (= 1 (get-in res [:state :diagnostics :binpkg-verification-failed])))))))

(defspec ^{:doc "BIP-011 Prop 4 (P-HOST-4, P-HOST-6): Unified dynamic rolling upgrade state machine executes host-then-node, ignores stale-generation callbacks with counted :diagnose, and atomically rolls back both host (@rootfs) and node bundle while never rolling back @bitecho-state."}
  prop-unified-rollout-state-machine-atomic-rollback-and-stale-gen-guard 25
  (prop/for-all [cmds (gen/vector
                       (gen/elements [:stale-callback
                                      :valid-advance-and-succeed
                                      :advance-fail-at-host
                                      :advance-fail-at-node
                                      :advance-tampered-code])
                       1 6)]
                (let [auth-kp (crypto/generate-keypair "d37-unified-auth")
                      auth-pk (env2-h/kp->pk-hex auth-kp)
                      auth-sk (:private auth-kp)
                      lkg-code-bytes (fressian/utf8->bytes "full-node-v0.23.14")
                      lkg-code-cid (deploy/sha256-hex lkg-code-bytes)
                      lkg-manifest (sample-manifest
                                    "amd64"
                                    [{:atom "sys-apps/openrc" :version "0.55" :cid (deploy/sha256-hex "openrc-0.55")}]
                                    [{:name "nodejs" :version "22.23.5" :cid (deploy/sha256-hex "node-22.23.5")}]
                                    [{:artifact "bitecho-full-node.cjs" :version "0.23.14" :cid lkg-code-cid}])
                      lkg-host-target {:arch "amd64"
                                       :profile-cid (:profile-cid lkg-manifest)
                                       :packages-manifest-cid (deploy/sha256-hex "pkg-manifest-v1")
                                       :kernel-version "6.1.0-56"
                                       :jdk-version "25.0.5"
                                       :node-version "22.23.5"
                                       :reboot-required? false
                                       :system-merkle-root (:system-merkle-root lkg-manifest)}
                      lkg-ptr (sign-pqc-config-pointer
                               {:network "devnet"
                                :seq 1
                                :activate-at-epoch 10
                                :code-target-cid lkg-code-cid
                                :host-target lkg-host-target
                                :system-merkle-root (:system-merkle-root lkg-manifest)})
                      st0 (deploy/init-unified-watcher-state
                           {:node-id :ns3
                            :stage :canary
                            :arch "amd64"
                            :current-pointer lkg-ptr
                            :current-host-target lkg-host-target
                            :current-code-cid lkg-code-cid
                            :current-merkle-root (:system-merkle-root lkg-manifest)
                            :rootfs-snapshot "rootfs-snap-0"
                            :state-subvolume "@bitecho-state"
                            :trusted-deploy-authorities #{auth-pk (:ms-pid @d37-pqc-deploy-auth)}})]
                  (loop [rem cmds
                         st st0
                         next-seq 2
                         ok-so-far? true]
                    (if (or (empty? rem) (not ok-so-far?))
                      ok-so-far?
                      (let [cmd (first rem)
                            cur-gen (:generation st)
                            lkg-before (:last-known-good st)
                            pkg-bytes (fressian/utf8->bytes (str "openssh-pkg-seq-" next-seq))
                            pkg-cid (deploy/sha256-hex pkg-bytes)
                            pkg-meta (deploy/sign-binpkg-artifact
                                      auth-sk
                                      {:arch "amd64"
                                       :atom "net-misc/openssh"
                                       :version (str "9.9_p" next-seq)
                                       :filename (str "openssh-9.9_p" next-seq ".gpkg.tar")
                                       :sha256-cid pkg-cid
                                       :signer-pubkey auth-pk})
                            new-code-bytes (fressian/utf8->bytes (str "full-node-seq-" next-seq))
                            new-code-cid (deploy/sha256-hex new-code-bytes)
                            new-manifest (sample-manifest
                                          "amd64"
                                          [{:atom "net-misc/openssh" :version (str "9.9_p" next-seq) :cid pkg-cid}]
                                          [{:name "nodejs" :version "22.23.5" :cid (deploy/sha256-hex "node-22.23.5")}]
                                          [{:artifact "bitecho-full-node.cjs" :version "0.23.15" :cid new-code-cid}])
                            new-host-target {:arch "amd64"
                                             :profile-cid (:profile-cid new-manifest)
                                             :packages-manifest-cid (deploy/sha256-hex (str "pkg-manifest-" next-seq))
                                             :kernel-version "6.1.0-56"
                                             :jdk-version "25.0.5"
                                             :node-version "22.23.5"
                                             :reboot-required? false
                                             :system-merkle-root (:system-merkle-root new-manifest)}
                            new-ptr (sign-pqc-config-pointer
                                     {:network "devnet"
                                      :seq next-seq
                                      :activate-at-epoch (+ 10 next-seq)
                                      :code-target-cid new-code-cid
                                      :host-target new-host-target
                                      :system-merkle-root (:system-merkle-root new-manifest)})]
                        (case cmd
                          :stale-callback
                          (let [[st' effs] (deploy/reduce-unified-rollout-tick
                                            st
                                            {:type :host-layer-applied
                                             :generation (dec cur-gen)
                                             :ok? true})]
                            (recur (rest rem)
                                   st'
                                   next-seq
                                   (and (= (inc (:dropped st)) (:dropped st'))
                                        (some #(= :stale-generation-callback (:reason %)) effs)
                                        (= (:state-subvolume st) "@bitecho-state"))))

                          :advance-tampered-code
                          (let [[st' effs] (deploy/reduce-unified-rollout-tick
                                            st
                                            {:type :pointer-advance
                                             :epoch (+ 10 next-seq)
                                             :pointer new-ptr
                                             :binpkg-artifacts [{:meta pkg-meta :bytes pkg-bytes}]
                                             :code-artifact-bytes (fressian/utf8->bytes "tampered-node-bytes")
                                             :expected-manifest new-manifest})]
                            (recur (rest rem)
                                   st'
                                   (inc next-seq)
                                   (and (= (:current-code-cid st') (:code-cid lkg-before))
                                        (= (:current-host-target st') (:host-target lkg-before))
                                        (some #(= :fx/diagnose (:fx/type %)) effs))))

                          :advance-fail-at-host
                          (let [[st1 _] (deploy/reduce-unified-rollout-tick
                                         st
                                         {:type :pointer-advance
                                          :epoch (+ 10 next-seq)
                                          :pointer new-ptr
                                          :binpkg-artifacts [{:meta pkg-meta :bytes pkg-bytes}]
                                          :code-artifact-bytes new-code-bytes
                                          :expected-manifest new-manifest})
                                [st2 effs2] (deploy/reduce-unified-rollout-tick
                                             st1
                                             {:type :host-layer-applied
                                              :epoch (+ 10 next-seq)
                                              :ok? false
                                              :error :emerge-exit-1})]
                            (recur (rest rem)
                                   st2
                                   (inc next-seq)
                                   (and (= :rolled-back (:phase st2))
                                        (= (:current-code-cid st2) (:code-cid lkg-before))
                                        (= (:current-host-target st2) (:host-target lkg-before))
                                        (= (:state-subvolume st2) "@bitecho-state")
                                        (some #(= :restore-rootfs-snapshot (:action %)) effs2)
                                        (some #(= :unified-rollout-combined-rollback (:reason %)) effs2))))

                          :advance-fail-at-node
                          (let [[st1 _] (deploy/reduce-unified-rollout-tick
                                         st
                                         {:type :pointer-advance
                                          :epoch (+ 10 next-seq)
                                          :pointer new-ptr
                                          :binpkg-artifacts [{:meta pkg-meta :bytes pkg-bytes}]
                                          :code-artifact-bytes new-code-bytes
                                          :expected-manifest new-manifest})
                                [st2 _] (deploy/reduce-unified-rollout-tick
                                         st1
                                         {:type :host-layer-applied
                                          :epoch (+ 10 next-seq)
                                          :ok? true
                                          :actual-merkle-root (:system-merkle-root new-manifest)})
                                [st3 effs3] (deploy/reduce-unified-rollout-tick
                                             st2
                                             {:type :node-layer-applied
                                              :epoch (+ 10 next-seq)
                                              :ok? false
                                              :error :node-rejoin-timeout})]
                            (recur (rest rem)
                                   st3
                                   (inc next-seq)
                                   (and (= :rolled-back (:phase st3))
                                        (= (:current-code-cid st3) (:code-cid lkg-before))
                                        (= (:current-host-target st3) (:host-target lkg-before))
                                        (= (:state-subvolume st3) "@bitecho-state")
                                        (some #(= :restore-rootfs-snapshot (:action %)) effs3)
                                        (some #(= :restore-lkg-node-bundle (:action %)) effs3)
                                        (some #(= :unified-rollout-combined-rollback (:reason %)) effs3))))

                          :valid-advance-and-succeed
                          (let [[st1 effs1] (deploy/reduce-unified-rollout-tick
                                             st
                                             {:type :pointer-advance
                                              :epoch (+ 10 next-seq)
                                              :pointer new-ptr
                                              :binpkg-artifacts [{:meta pkg-meta :bytes pkg-bytes}]
                                              :code-artifact-bytes new-code-bytes
                                              :expected-manifest new-manifest})
                                [st2 effs2] (deploy/reduce-unified-rollout-tick
                                             st1
                                             {:type :host-layer-applied
                                              :epoch (+ 10 next-seq)
                                              :ok? true
                                              :actual-merkle-root (:system-merkle-root new-manifest)})
                                [st3 effs3] (deploy/reduce-unified-rollout-tick
                                             st2
                                             {:type :node-layer-applied
                                              :epoch (+ 10 next-seq)
                                              :ok? true
                                              :attested-pointer-seq next-seq
                                              :attested-merkle-root (:system-merkle-root new-manifest)})]
                            (recur (rest rem)
                                   st3
                                   (inc next-seq)
                                   (and (some #(= :take-rootfs-snapshot (:action %)) effs1)
                                        (some #(= :apply-host-binpkgs (:action %)) effs1)
                                        (some #(= :swap-full-node-bundle (:action %)) effs2)
                                        (= :watching (:phase st3))
                                        (= new-code-cid (:current-code-cid st3))
                                        (= (:system-merkle-root new-manifest) (:current-merkle-root st3))
                                        (some #(= :audit-record (:kind %)) effs3)))))))))))

;; =============================================================================
;; 2. Deterministic Proof Scenarios S-D37-1 through S-D37-7
;; =============================================================================

(deftest s-d37-1-reproducible-image-test
  (testing "S-D37-1: Two independent builds of P-HOST-1 from pinned inputs produce identical OS & runtime subtree hashes"
    (let [profile-amd64 (deploy/gentoo-profile-spec "amd64")
          profile-arm64 (deploy/gentoo-profile-spec "arm64")
          os-pkgs [{:atom "sys-kernel/gentoo-kernel-bin" :version "6.1.0-56" :cid (deploy/sha256-hex "kernel-6.1.0-56")}
                   {:atom "sys-apps/openrc" :version "0.55.1" :cid (deploy/sha256-hex "openrc-0.55.1")}
                   {:atom "net-misc/openssh" :version "9.9_p1" :cid (deploy/sha256-hex "openssh-9.9_p1")}
                   {:atom "sys-fs/btrfs-progs" :version "6.11" :cid (deploy/sha256-hex "btrfs-6.11")}]
          runtimes [{:name "openjdk" :version "25.0.5.1+2-LTS" :cid (deploy/sha256-hex "temurin-25.0.5")}
                    {:name "nodejs" :version "22.23.5" :cid (deploy/sha256-hex "node-22.23.5")}]
          apps [{:artifact "bitecho-full-node.cjs" :version "0.23.15" :cid (deploy/sha256-hex "full-node-0.23.15")}]
          build-1 (sample-manifest "amd64" os-pkgs runtimes apps)
          build-2 (sample-manifest "amd64" (reverse os-pkgs) (reverse runtimes) apps)
          repro (deploy/verify-reproducible-builds build-1 build-2)
          non-repro-build (sample-manifest "amd64"
                                           (conj os-pkgs {:atom "app-misc/nondet" :version "1.0" :cid (deploy/sha256-hex "ts-999")})
                                           runtimes
                                           apps)
          non-repro-res (deploy/verify-reproducible-builds build-1 non-repro-build)]
      (is (and (and (true? (:ok? (deploy/validate-profile-spec profile-amd64)))
                    (true? (:ok? (deploy/validate-profile-spec profile-arm64)))
                    (= "default/linux/amd64/23.0/no-multilib/hardened" (:profile profile-amd64))
                    (= "default/linux/arm64/23.0/no-multilib/hardened" (:profile profile-arm64))
                    (= :openrc (:init profile-amd64))
                    (= :supervise-daemon (:supervisor profile-amd64))
                    (= "@bitecho-state" (get-in profile-amd64 [:subvolumes :state]))
                    (true? (:reproducible? repro)))
               (= (get-in build-1 [:subtree-roots :os-subtree])
                  (get-in build-2 [:subtree-roots :os-subtree]))
               (= (get-in build-1 [:subtree-roots :runtime-subtree])
                  (get-in build-2 [:subtree-roots :runtime-subtree]))
               (and (= (:system-merkle-root build-1) (:system-merkle-root build-2))
                    (false? (:reproducible? non-repro-res))
                    (= [:os-subtree] (:divergent-subtrees non-repro-res)))
               (some #(= :non-reproducible-image-build (:reason %)) (:effects non-repro-res)))))))

(deftest s-d37-2-pointer-driven-host-update-test
  (testing "S-D37-2: :host-target pointer move applies signed binpkg update on canary at epoch gate, refuses tampered/unsigned, emits P-DEPLOY-5 audit records"
    (let [auth-kp (crypto/generate-keypair "s-d37-2-auth")
          auth-pk (env2-h/kp->pk-hex auth-kp)
          auth-sk (:private auth-kp)
          pkg-bytes (fressian/utf8->bytes "openssh-9.9_p2-gpkg-tar-content")
          pkg-cid (deploy/sha256-hex pkg-bytes)
          signed-pkg (deploy/sign-binpkg-artifact
                      auth-sk
                      {:arch "amd64"
                       :atom "net-misc/openssh"
                       :version "9.9_p2"
                       :filename "openssh-9.9_p2.gpkg.tar"
                       :sha256-cid pkg-cid
                       :signer-pubkey auth-pk})
          unsigned-pkg (dissoc signed-pkg :signature)
          host-target {:arch "amd64"
                       :profile-cid (deploy/sha256-hex "hardened-amd64")
                       :packages-manifest-cid (deploy/sha256-hex "manifest-openssh-9.9p2")
                       :kernel-version "6.1.0-56"
                       :jdk-version "25.0.5"
                       :node-version "22.23.5"
                       :reboot-required? false}
          cfg-ptr (sign-pqc-config-pointer
                   {:network "devnet"
                    :seq 2
                    :activate-at-epoch 20
                    :code-target-cid (deploy/sha256-hex "full-node-0.23.15")
                    :host-target host-target})
          node-st {:epoch 19
                   :node-id :ns3
                   :trusted-deploy-authorities #{auth-pk (:ms-pid @d37-pqc-deploy-auth)}
                   :config (schema/devnet-6-config)
                   :audit-trail []
                   :diagnostics {}}
          ;; Refuses tampered bytes & unsigned package
          tampered-res (deploy/verify-host-target node-st host-target [{:meta signed-pkg :bytes (fressian/utf8->bytes "tampered")}])
          unsigned-res (deploy/verify-host-target node-st host-target [{:meta unsigned-pkg :bytes pkg-bytes}])
          ;; Valid package succeeds
          valid-res (deploy/verify-host-target node-st host-target [{:meta signed-pkg :bytes pkg-bytes}])
          ;; Stage & activate config pointer at epoch 20
          staged (deploy/stage-config-pointer node-st cfg-ptr)
          activated (deploy/apply-epoch-boundary-configs (:state staged) 20)
          audit-check (deploy/reconstruct-cluster-history-from-audit-trail (get-in activated [:state :audit-trail]) 20)]
      (is (and (false? (:ok? tampered-res))
               (some #(= :binpkg-verification-failed (:reason %)) (:effects tampered-res))
               (false? (:ok? unsigned-res))
               (some #(= :binpkg-verification-failed (:reason %)) (:effects unsigned-res))
               (true? (:ok? valid-res))
               (true? (:ok? staged))
               (true? (:activated? activated))
               (= host-target (get-in activated [:state :config :host-target]))
               (true? (:chain-valid? audit-check))))
      (is (true? (:signatures-valid? audit-check))))))

(deftest s-d37-3-host-rollback-preserves-state-subvolume-test
  (testing "S-D37-3: Failed host update gate restores pre-update @rootfs snapshot while @bitecho-state and node identity remain untouched"
    (let [node-pk (env2-h/kp->pk-hex (crypto/generate-keypair "s-d37-3-ns3"))
          h0 (deploy/init-host-state
              {:node-id :ns3
               :arch "amd64"
               :os-id "gentoo"
               :pubkey node-pk
               :balance 500000
               :epoch 34329
               :ips {:internal "10.128.0.5" :external "34.59.10.2"}
               :bootstrap-descriptors ["ns1.bitecho.org:443" "ns2.bitecho.org:443"]
               :home-sets #{:home-a :home-b}
               :rootfs-snapshot "rootfs-snap-pre-update"
               :state-subvolume "@bitecho-state"})
          [h1 effs1] (deploy/reduce-host-update h0 {:type :take-rootfs-snapshot
                                                    :snapshot-id "rootfs-snap-ep-34329"
                                                    :epoch 34329})
          [h2 _] (deploy/reduce-host-update h1 {:type :apply-host-update
                                                :epoch 34330
                                                :target-packages-cid (deploy/sha256-hex "bad-pkg-set")})
          [h3 effs3] (deploy/reduce-host-update h2 {:type :gate-failed
                                                    :epoch 34331
                                                    :reason :post-update-health-check-failed})]
      (is (and (some #(= :create-btrfs-snapshot (:action %)) effs1)
               (= :rolled-back (:phase h3))
               (= "rootfs-snap-ep-34329" (:active-rootfs-snapshot h3))))
      ;; @bitecho-state and node identity are NEVER rolled back
      (is (and (and (= "@bitecho-state" (:state-subvolume h3))
                    (= node-pk (:pubkey h3))
                    (= 500000 (:balance h3))
                    (= 34329 (:state-epoch h3))
                    (= #{:home-a :home-b} (:home-sets h3)))
               (some #(and (= :restore-rootfs-snapshot (:action %))
                           (= "rootfs-snap-ep-34329" (:snapshot-id %))
                           (false? (:rollback-state-subvolume? %)))
                     effs3)
               (some #(= :host-update-rolled-back (:reason %)) effs3))))))

(deftest s-d37-4-transition-continuity-and-pivot-abort-rollback-test
  (testing "S-D37-4: P-HOST-3 live migration preserves pubkey, balance, epoch, IPs, bootstrap descriptors, and home sets; pivot abort rolls back cleanly to Debian"
    (let [node-pk (env2-h/kp->pk-hex (crypto/generate-keypair "s-d37-4-ns3"))
          debian-state (deploy/init-host-state
                        {:node-id :ns3
                         :arch "amd64"
                         :os-id "debian-12"
                         :pubkey node-pk
                         :balance 1250000
                         :epoch 34329
                         :ips {:internal "10.128.0.5" :external "34.59.10.2"}
                         :bootstrap-descriptors ["ns1.bitecho.org:443" "ns2.bitecho.org:443" "ns3.bitecho.org:443"]
                         :home-sets #{:subnet-alpha :subnet-beta}
                         :rootfs-snapshot "debian-pre-migration-snap"
                         :state-subvolume "@bitecho-state"})
          ;; Path A: Deliberate abort at pivot step rolls back to Debian
          [aborted abort-effs] (deploy/reduce-host-update
                                debian-state
                                {:type :stage3-pivot-abort
                                 :epoch 34329
                                 :pre-migration-snapshot "debian-pre-migration-snap"
                                 :reason :deliberate-pivot-abort})
          ;; Path B: Successful Stage3 live migration to Gentoo
          [migrated mig-effs] (deploy/reduce-host-update
                               aborted
                               {:type :stage3-live-migrate
                                :epoch 34330
                                :target-os "gentoo-2.18-hardened-openrc"
                                :stage3-cid (deploy/sha256-hex "stage3-amd64-hardened-openrc")
                                :peak-ram-mib 464
                                :peak-disk-mib 4206
                                :reboot-downtime-s 21})]
      ;; Abort verification
      (is (and (= "debian-12" (:os-id aborted))
               (= :rolled-back (:phase aborted))
               (= node-pk (:pubkey aborted))
               (= 1250000 (:balance aborted))
               (some #(= :stage3-pivot-aborted-rollback (:reason %)) abort-effs)))
      ;; Successful migration continuity verification
      (is (and (and (= "gentoo-2.18-hardened-openrc" (:os-id migrated))
                    (= :steady (:phase migrated))
                    (= node-pk (:pubkey migrated))
                    (= 1250000 (:balance migrated))
                    (= 34329 (:state-epoch migrated))
                    (= {:internal "10.128.0.5" :external "34.59.10.2"} (:ips migrated)))
               (= ["ns1.bitecho.org:443" "ns2.bitecho.org:443" "ns3.bitecho.org:443"]
                  (:bootstrap-descriptors migrated))
               (= #{:subnet-alpha :subnet-beta} (:home-sets migrated))
               (= "@bitecho-state" (:state-subvolume migrated))
               (some #(= :audit-record (:kind %)) mig-effs))))))

(deftest s-d37-5-root-hash-attestation-and-divergence-localization-test
  (testing "S-D37-5: External verifier recomputes Merkle root from published manifest alone, verifies per-layer proof, localizes single-package divergence to :os-subtree"
    (let [os-pkgs [{:atom "sys-apps/openrc" :version "0.55.1" :cid (deploy/sha256-hex "openrc-0.55.1")}
                   {:atom "net-misc/openssh" :version "9.9_p1" :cid (deploy/sha256-hex "openssh-9.9_p1")}]
          runtimes [{:name "openjdk" :version "25.0.5" :cid (deploy/sha256-hex "jdk-25.0.5")}
                    {:name "nodejs" :version "22.23.5" :cid (deploy/sha256-hex "node-22.23.5")}]
          apps [{:artifact "bitecho-full-node.cjs" :version "0.23.15" :cid (deploy/sha256-hex "full-node-0.23.15")}]
          expected-manifest (sample-manifest "amd64" os-pkgs runtimes apps)
          claimed-root (:system-merkle-root expected-manifest)
          ;; External verifier receives only the manifest (stripped of precomputed roots) and recomputes
          external-view (dissoc expected-manifest :system-merkle-root :subtree-roots)
          recomputed (deploy/compute-system-merkle-root external-view)
          os-proof (deploy/generate-layer-proof expected-manifest :os-subtree)
          rt-proof (deploy/generate-layer-proof expected-manifest :runtime-subtree)
          app-proof (deploy/generate-layer-proof expected-manifest :app-subtree)
          ;; Single OS package change flips ONLY :os-subtree and the root
          drifted-manifest (sample-manifest
                            "amd64"
                            [(first os-pkgs)
                             {:atom "net-misc/openssh" :version "9.9_p2" :cid (deploy/sha256-hex "openssh-9.9_p2")}]
                            runtimes
                            apps)
          div (deploy/localize-merkle-divergence expected-manifest drifted-manifest)]
      (is (and (and (= claimed-root (:system-merkle-root recomputed))
                    (true? (:valid? (deploy/verify-layer-proof os-proof claimed-root)))
                    (true? (:valid? (deploy/verify-layer-proof rt-proof claimed-root)))
                    (true? (:valid? (deploy/verify-layer-proof app-proof claimed-root)))
                    (false? (:match? div))
                    (= [:os-subtree] (:divergent-subtrees div)))
               (= (get-in expected-manifest [:subtree-roots :runtime-subtree])
                  (get-in drifted-manifest [:subtree-roots :runtime-subtree]))
               (= (get-in expected-manifest [:subtree-roots :app-subtree])
                  (get-in drifted-manifest [:subtree-roots :app-subtree])))))))

(deftest s-d37-6-kexec-kernel-update-and-fallback-gate-test
  (testing "S-D37-6: Kernel bump with :reboot-required? true completes via kexec inside downtime budget; failure falls back to cold reboot and two consecutive failures trip stage gate"
    (let [h0 (deploy/init-host-state
              {:node-id :ns3
               :arch "amd64"
               :os-id "gentoo"
               :kernel-version "6.1.0-56"
               :kexec-budget-ms 10000})
          ;; 1. Successful kexec kernel bump inside downtime budget (4200ms <= 10000ms)
          [h-ok effs-ok] (deploy/reduce-kexec-update
                          h0
                          {:epoch 40
                           :kernel-version "6.6.62-gentoo"
                           :reboot-required? true
                           :kexec-ok? true
                           :downtime-ms 4200})
          ;; 2. First kexec failure falls back to cold reboot (gate NOT tripped yet)
          [h-fail1 effs-fail1] (deploy/reduce-kexec-update
                                h-ok
                                {:epoch 41
                                 :kernel-version "6.6.63-gentoo"
                                 :reboot-required? true
                                 :kexec-ok? false
                                 :downtime-ms 45000})
          ;; 3. Second consecutive kexec failure trips the stage gate
          [h-fail2 effs-fail2] (deploy/reduce-kexec-update
                                h-fail1
                                {:epoch 42
                                 :kernel-version "6.6.64-gentoo"
                                 :reboot-required? true
                                 :kexec-ok? false
                                 :downtime-ms 46000})]
      (is (and (= "6.6.62-gentoo" (:kernel-version h-ok))
               (= 0 (:kexec-consecutive-failures h-ok))
               (some #(= :kexec-reboot (:action %)) effs-ok)
               (= 1 (:kexec-consecutive-failures h-fail1))
               (not (true? (:stage-gate-tripped? h-fail1)))
               (some #(= :cold-reboot (:action %)) effs-fail1)
               (some #(= :kexec-fallback-cold-reboot (:reason %)) effs-fail1)
               (= 2 (:kexec-consecutive-failures h-fail2))
               (true? (:stage-gate-tripped? h-fail2))
               (= :gate-tripped (:phase h-fail2))))
      (is (some #(= :kexec-consecutive-failures-gate-tripped (:reason %)) effs-fail2)))))

(deftest s-d37-7-unified-pointer-move-and-combined-rollback-test
  (testing "S-D37-7: Single config-pointer advance rolls binpkg + full-node release with no manual step; second-layer failure or tampered artifact trips combined mechanical rollback"
    (let [auth-kp (crypto/generate-keypair "s-d37-7-auth")
          auth-pk (env2-h/kp->pk-hex auth-kp)
          auth-sk (:private auth-kp)
          v14-bytes (fressian/utf8->bytes "bitecho-full-node-0.23.14")
          v14-cid (deploy/sha256-hex v14-bytes)
          v14-manifest (sample-manifest
                        "amd64"
                        [{:atom "net-misc/openssh" :version "9.9_p1" :cid (deploy/sha256-hex "openssh-9.9p1")}]
                        [{:name "nodejs" :version "22.23.5" :cid (deploy/sha256-hex "node-22.23.5")}]
                        [{:artifact "bitecho-full-node.cjs" :version "0.23.14" :cid v14-cid}])
          v14-host {:arch "amd64"
                    :profile-cid (:profile-cid v14-manifest)
                    :packages-manifest-cid (deploy/sha256-hex "pkgs-v14")
                    :kernel-version "6.1.0-56"
                    :jdk-version "25.0.5"
                    :node-version "22.23.5"
                    :reboot-required? false
                    :system-merkle-root (:system-merkle-root v14-manifest)}
          v14-ptr (sign-pqc-config-pointer
                   {:network "devnet"
                    :seq 1
                    :activate-at-epoch 50
                    :code-target-cid v14-cid
                    :host-target v14-host
                    :system-merkle-root (:system-merkle-root v14-manifest)})
          ;; Prepare v15 unified advance (binpkg + full-node release)
          pkg-v15-bytes (fressian/utf8->bytes "openssh-9.9_p2.gpkg.tar")
          pkg-v15-cid (deploy/sha256-hex pkg-v15-bytes)
          pkg-v15-meta (deploy/sign-binpkg-artifact
                        auth-sk
                        {:arch "amd64"
                         :atom "net-misc/openssh"
                         :version "9.9_p2"
                         :filename "openssh-9.9_p2.gpkg.tar"
                         :sha256-cid pkg-v15-cid
                         :signer-pubkey auth-pk})
          v15-bytes (fressian/utf8->bytes "bitecho-full-node-0.23.15")
          v15-cid (deploy/sha256-hex v15-bytes)
          v15-manifest (sample-manifest
                        "amd64"
                        [{:atom "net-misc/openssh" :version "9.9_p2" :cid pkg-v15-cid}]
                        [{:name "nodejs" :version "22.23.5" :cid (deploy/sha256-hex "node-22.23.5")}]
                        [{:artifact "bitecho-full-node.cjs" :version "0.23.15" :cid v15-cid}])
          v15-host {:arch "amd64"
                    :profile-cid (:profile-cid v15-manifest)
                    :packages-manifest-cid (deploy/sha256-hex "pkgs-v15")
                    :kernel-version "6.1.0-56"
                    :jdk-version "25.0.5"
                    :node-version "22.23.5"
                    :reboot-required? false
                    :system-merkle-root (:system-merkle-root v15-manifest)}
          v15-ptr (sign-pqc-config-pointer
                   {:network "devnet"
                    :seq 2
                    :activate-at-epoch 58
                    :code-target-cid v15-cid
                    :host-target v15-host
                    :system-merkle-root (:system-merkle-root v15-manifest)})
          w0 (deploy/init-unified-watcher-state
              {:node-id :ns3
               :stage :canary
               :arch "amd64"
               :current-pointer v14-ptr
               :current-host-target v14-host
               :current-code-cid v14-cid
               :current-merkle-root (:system-merkle-root v14-manifest)
               :rootfs-snapshot "rootfs-snap-v14"
               :state-subvolume "@bitecho-state"
               :trusted-deploy-authorities #{auth-pk (:ms-pid @d37-pqc-deploy-auth)}})
          ;; A. Happy path: host-then-node succeeds atomically
          [w1 effs1] (deploy/reduce-unified-rollout-tick
                      w0
                      {:type :pointer-advance
                       :epoch 58
                       :pointer v15-ptr
                       :binpkg-artifacts [{:meta pkg-v15-meta :bytes pkg-v15-bytes}]
                       :code-artifact-bytes v15-bytes
                       :expected-manifest v15-manifest})
          [w2 effs2] (deploy/reduce-unified-rollout-tick
                      w1
                      {:type :host-layer-applied
                       :epoch 58
                       :ok? true
                       :actual-merkle-root (:system-merkle-root v15-manifest)})
          [w3 effs3] (deploy/reduce-unified-rollout-tick
                      w2
                      {:type :node-layer-applied
                       :epoch 58
                       :ok? true
                       :attested-pointer-seq 2
                       :attested-merkle-root (:system-merkle-root v15-manifest)})
          ;; B. Second-layer failure after first layer applied -> combined mechanical rollback!
          [w-rb-final effs-rb] (deploy/reduce-unified-rollout-tick
                                w2
                                {:type :node-layer-applied
                                 :epoch 58
                                 :ok? false
                                 :error :full-node-self-test-failed})
          ;; C. Tampered binpkg rejected before anything is applied
          [w-tamp effs-tamp] (deploy/reduce-unified-rollout-tick
                              w0
                              {:type :pointer-advance
                               :epoch 58
                               :pointer v15-ptr
                               :binpkg-artifacts [{:meta pkg-v15-meta :bytes (fressian/utf8->bytes "corrupted-binpkg")}]
                               :code-artifact-bytes v15-bytes
                               :expected-manifest v15-manifest})]
      ;; Happy path assertions
      (is (and (= :applying-host (:phase w1))
               (some #(= :take-rootfs-snapshot (:action %)) effs1)
               (some #(= :apply-host-binpkgs (:action %)) effs1)
               (= :applying-node (:phase w2))
               (some #(= :swap-full-node-bundle (:action %)) effs2)
               (some #(= :exit-75-respawn (:action %)) effs2)
               (= :watching (:phase w3))
               (= v15-cid (:current-code-cid w3))
               (= (:system-merkle-root v15-manifest) (:current-merkle-root w3))
               (= 2 (get-in w3 [:current-pointer :seq]))
               (some #(= :audit-record (:kind %)) effs3)
               (true? (:chain-valid? (deploy/reconstruct-cluster-history-from-audit-trail (:audit-trail w3) 58)))))
      ;; Combined rollback assertions (host + node consistent on v14, @bitecho-state untouched)
      (is (and (= :rolled-back (:phase w-rb-final))
               (= v14-cid (:current-code-cid w-rb-final))
               (= v14-host (:current-host-target w-rb-final))
               (= (:system-merkle-root v14-manifest) (:current-merkle-root w-rb-final))
               (= "@bitecho-state" (:state-subvolume w-rb-final))
               (some #(= :restore-rootfs-snapshot (:action %)) effs-rb)
               (some #(= :restore-lkg-node-bundle (:action %)) effs-rb)
               (some #(= :unified-rollout-combined-rollback (:reason %)) effs-rb)
               (true? (:chain-valid? (deploy/reconstruct-cluster-history-from-audit-trail (:audit-trail w-rb-final) 58)))))
      ;; Tampered artifact rejection assertions
      (is (and (= :watching (:phase w-tamp))
               (= v14-cid (:current-code-cid w-tamp))
               (some #(= :unified-pointer-verification-failed (:reason %)) effs-tamp))))))

(deftest s-d37-8-ops-scripts-runbook-and-bip011-receipt-test
  (testing "Rule 6: Co-committed ops scripts, OpenRC init scripts, provider-agnostic runbook, version bump, and BIP-011 8-gate receipt"
    (is (some? (re-matches #"^\d+\.\d+\.\d+$" schema/version)))
    (is (not (.exists (io/file "scripts/gentoo-stage3-live-migrate.sh")))
        "One-time Debian->Gentoo migration script retired by BIP-046 W1c 5.2")
    (doseq [path ["docs/runbooks/gentoo-stage3-live-migration.md"
                  "scripts/gentoo-openrc/bitecho-infra.initd"
                  "scripts/gentoo-openrc/bitecho-validator.initd"
                  "scripts/run-infra-node.sh"
                  "scripts/run-validator-node.sh"
                  "docs/bips/bip-011-v02315.edn"]]
      (is (.exists (io/file path)) (str "Required co-committed deliverable missing: " path)))
    (let [infra-initd (slurp "scripts/gentoo-openrc/bitecho-infra.initd")
          val-initd (slurp "scripts/gentoo-openrc/bitecho-validator.initd")
          run-infra (slurp "scripts/run-infra-node.sh")
          run-val (slurp "scripts/run-validator-node.sh")
          bip011-spec (edn/read-string (slurp "docs/bips/bip-011-v02315.edn"))
          gate-check (gov/verify-bip-admission-gates bip011-spec)]
      (is (and (str/includes? infra-initd "supervise-daemon")
               (str/includes? val-initd "supervise-daemon")
               (str/includes? run-infra "active.edn")
               (str/includes? run-val "active.edn")))
      (is (true? (:ok? gate-check)) (str "BIP-011 missing gates: " (:missing-gates gate-check)))
      (is (empty? (:missing-gates gate-check))))))

;; =============================================================================
;; Section: d47_bip027_s1_state_diet
;; =============================================================================

(defn- make-hex-id
  [prefix idx]
  (let [raw (format "%064x" (long idx))]
    (str prefix raw)))

(defn- make-vote-map
  [b-hash ep voters]
  (into {}
        (map (fn [v]
               [v (streamlet/->Vote b-hash ep (make-hex-id "" (+ (* 1000 ep) (hash v))))]))
        voters))

(defn- simulate-devnet-epochs
  "Simulates `total-epochs` of steady-state devnet traffic:
   - `receipts-per-epoch` receipts staged and executed per epoch (realistic ~76-char receipt IDs)
   - 1 finalized block per epoch with `receipts-per-epoch` tx payloads + 6 validator vote proofs
   - 2 stale/out-of-order future votes per epoch (1 for current/older epoch, 1 for future epoch)
   - Calls `sm/prune-epoch-state` and `streamlet/prune-streamlet-state` each epoch."
  ([total-epochs receipts-per-epoch]
   (simulate-devnet-epochs total-epochs receipts-per-epoch {}))
  ([total-epochs receipts-per-epoch cfg-overrides]
   (let [voters (mapv #(make-hex-id "" (+ 100 %)) (range 6))
         cfg (merge schema/default-config
                    {:validators voters
                     :max-tracked-receipts 10000}
                    cfg-overrides)
         init-st (-> (sm/init-state [] (first voters) cfg)
                     (assoc :validators voters
                            :blocks {}
                            :notarized-blocks #{}
                            :finalized-blocks #{}
                            :executed-finalized-blocks #{}
                            :executed-finalized-blocks-order []
                            :block-votes {}
                            :block-vote-proofs {}
                            :future-votes {}
                            :head-hash "genesis"
                            :latest-finalized-block-hash nil
                            :last-executed-finalized-epoch 0))]
     (reduce
      (fn [st ep]
        (let [parent (or (:head-hash st) "genesis")
              rcpts (mapv (fn [j]
                            (let [rid (make-hex-id "gossip-burn:" (+ (* ep 100) j))]
                              {:receipt-id rid
                               :type :burn
                               :sender (first voters)
                               :amount 10
                               :epoch ep}))
                          (range receipts-per-epoch))
             ;; Stage receipts
              st1 (reduce (fn [s r] (:state (sm/stage-receipt s r))) st rcpts)
             ;; Create block for ep
              blk (streamlet/->Block ep parent rcpts (nth voters (mod ep (count voters))) (make-hex-id "" (+ 900000 ep)))
              bh (streamlet/hash-block blk)
              vmap (make-vote-map bh ep voters)
             ;; Advance finalization to ep - 2 (realistic 2-epoch Streamlet lag)
              fin-ep (max 0 (- ep 2))
             ;; Record executed receipts & finalized blocks
              prev-hashes (or (:__sim-hashes st1) {})
              fin-bh (get prev-hashes fin-ep)
             ;; Add 1 stale future vote (at fin-ep) and 1 genuinely future vote (at ep + 3)
              stale-fv-hash (make-hex-id "stale-blk-" ep)
              future-fv-hash (make-hex-id "fut-blk-" (+ ep 3))
              dummy-pk (byte-array 32 (byte 1))
              st2 (-> st1
                      (assoc :epoch ep
                             :head-hash bh
                             :__sim-hashes (assoc prev-hashes ep bh))
                      (assoc-in [:blocks bh] blk)
                      (update :notarized-blocks conj bh)
                      (assoc-in [:block-votes bh] (set voters))
                      (assoc-in [:block-vote-proofs bh] vmap)
                      (assoc-in [:future-votes stale-fv-hash]
                                [{:vote (streamlet/->Vote stale-fv-hash (max 1 fin-ep) (make-hex-id "" (+ 500000 ep)))
                                  :sender-pubkey-bytes dummy-pk}])
                      (assoc-in [:future-votes future-fv-hash]
                                [{:vote (streamlet/->Vote future-fv-hash (+ ep 3) (make-hex-id "" (+ 600000 ep)))
                                  :sender-pubkey-bytes dummy-pk}]))
             ;; Mark receipts from ep as executed & advance finalization
              st3 (if (and fin-bh (pos? fin-ep))
                    (let [fin-rcpts (:payload (get-in st2 [:blocks fin-bh]))
                          st-exec (reduce (fn [s r]
                                            (let [rid (:receipt-id r)
                                                  ord (conj (or (:executed-receipt-order s) []) rid)
                                                  ids (conj (or (:executed-receipt-ids s) #{}) rid)]
                                              (-> s
                                                  (assoc :executed-receipt-order ord
                                                         :executed-receipt-ids ids)
                                                  (assoc-in [:receipt-epochs rid] fin-ep))))
                                          st2
                                          fin-rcpts)]
                      (-> st-exec
                          (update :finalized-blocks conj fin-bh)
                          (update :executed-finalized-blocks conj fin-bh)
                          (update :executed-finalized-blocks-order conj fin-bh)
                          (assoc :latest-finalized-block-hash fin-bh
                                 :last-executed-finalized-epoch fin-ep)))
                    st2)]
          (-> st3
              (sm/prune-epoch-state ep cfg)
              (streamlet/prune-streamlet-state))))
      init-st
      (range 1 (inc total-epochs))))))

(defn- snapshot-byte-size
  [state]
  (let [clean (dissoc state :__sim-hashes)
        encoded (core-mesh/encode-snapshot-bytes clean)]
    (fressian/count-bytes encoded)))

;; =============================================================================
;; 1. State-growth invariant: < 1 MB and non-increasing at constant traffic
;; =============================================================================

(defspec ^{:doc "BIP-027 S1: Steady-state Fressian snapshot stays < 1 MB and non-increasing at constant devnet traffic."}
  prop-s1-steady-state-snapshot-under-1mb-and-bounded 12
  (prop/for-all [receipts-per-epoch (gen/choose 2 6)
                 base-epochs (gen/choose 120 160)
                 extra-epochs (gen/choose 40 80)]
                (let [opts {:max-executed-root-depths 64}
                      st-early (simulate-devnet-epochs base-epochs receipts-per-epoch opts)
                      st-late (simulate-devnet-epochs (+ base-epochs extra-epochs) receipts-per-epoch opts)
                      bytes-early (snapshot-byte-size st-early)
                      bytes-late (snapshot-byte-size st-late)
                      one-mb (* 1024 1024)]
                  (and (< bytes-early one-mb)
                       (< bytes-late one-mb)
                       ;; Steady-state collection cardinalities are non-increasing
                       (<= (count (:known-receipt-order st-late)) (count (:known-receipt-order st-early)))
                       (<= (count (:executed-receipt-order st-late)) (count (:executed-receipt-order st-early)))
                       (<= (count (:blocks st-late)) (count (:blocks st-early)))
                       (<= (count (:block-vote-proofs st-late)) (count (:block-vote-proofs st-early)))
                       (<= (count (:future-votes st-late)) (count (:future-votes st-early)))
                       ;; Snapshot byte size is bounded and non-increasing (allow <= 1% varint width jitter)
                       (<= bytes-late (+ bytes-early (max 1024 (quot bytes-early 100))))))))

(deftest test-s1-steady-state-default-config-under-1mb
  (testing "Unmodified default-config at high devnet traffic (20 rcpts/epoch) stays < 1 MB and flat past warmup"
    (let [st-520 (simulate-devnet-epochs 520 20)
          st-600 (simulate-devnet-epochs 600 20)
          b-520 (snapshot-byte-size st-520)
          b-600 (snapshot-byte-size st-600)
          one-mb (* 1024 1024)]
      (is (and (< b-520 one-mb)
               (< b-600 one-mb)
               (= (count (:known-receipt-order st-520)) (count (:known-receipt-order st-600)))
               (= (count (:executed-receipt-order st-520)) (count (:executed-receipt-order st-600)))
               (= (count (:blocks st-520)) (count (:blocks st-600)))
               (= (count (:block-vote-proofs st-520)) (count (:block-vote-proofs st-600)))
               (= (count (:future-votes st-520)) (count (:future-votes st-600)))))
      (is (<= b-600 (+ b-520 1024))))))

;; =============================================================================
;; 2. Dedup invariant (fails-for-the-right-reason) + bare-string shape
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.1: Receipt-order vectors keep bare-string shape, retain receipts inside finalized_epoch - SAFETY, and prune beyond."}
  prop-s1-1-receipt-horizon-dedup-and-bare-string-shape 50
  (prop/for-all [safety (gen/choose 16 96)
                 fin-epoch (gen/choose 200 2000)
                 extra-inside (gen/choose 0 10)
                 extra-outside (gen/choose 0 10)]
                (let [inside-ep (inc (- fin-epoch safety)) ;; finalized_epoch - SAFETY + 1 (just inside)
                      boundary-ep (- fin-epoch safety)      ;; finalized_epoch - SAFETY (at cutoff -> pruned)
                      older-ep (max 1 (- boundary-ep extra-outside))
                      newer-ep (+ inside-ep extra-inside)
                      rid-inside (str "rcpt-inside-" inside-ep)
                      rid-newer (str "rcpt-newer-" newer-ep)
                      rid-boundary (str "rcpt-boundary-" boundary-ep)
                      rid-older (str "rcpt-older-" older-ep)
                      cfg (assoc schema/default-config
                                 :receipt-replay-safety-epochs safety
                                 :max-tracked-receipts 10000)
                      base-st (-> (sm/init-state [] "node-a" cfg)
                                  (assoc :epoch (+ fin-epoch 2)
                                         :last-executed-finalized-epoch fin-epoch))
                      ;; Stage all 4 receipts with their epochs
                      st-staged (reduce (fn [s [rid ep]]
                                          (:state (sm/stage-receipt s {:receipt-id rid
                                                                       :type :burn
                                                                       :sender "node-a"
                                                                       :amount 10
                                                                       :epoch ep})))
                                        base-st
                                        [[rid-older older-ep]
                                         [rid-boundary boundary-ep]
                                         [rid-inside inside-ep]
                                         [rid-newer newer-ep]])
                      ;; Also mark all 4 as executed
                      st-exec (-> st-staged
                                  (assoc :executed-receipt-ids #{rid-older rid-boundary rid-inside rid-newer}
                                         :executed-receipt-order [rid-older rid-boundary rid-inside rid-newer]))
                      pruned (sm/prune-epoch-state st-exec (+ fin-epoch 2) cfg)
                      ;; Attempt replay of the receipt just inside the horizon
                      replay-inside (sm/stage-receipt pruned {:receipt-id rid-inside
                                                              :type :burn
                                                              :sender "node-a"
                                                              :amount 10
                                                              :epoch inside-ep})
                      known-ord (:known-receipt-order pruned)
                      exec-ord (:executed-receipt-order pruned)
                      known-ids (:known-receipt-ids pruned)
                      exec-ids (:executed-receipt-ids pruned)
                      ep-map (:receipt-epochs pruned)]
                  (and
                   ;; Bare-string vector shape strictly preserved
                   (vector? known-ord)
                   (vector? exec-ord)
                   (every? string? known-ord)
                   (every? string? exec-ord)
                   ;; Just-inside and newer receipts MUST survive
                   (contains? known-ids rid-inside)
                   (contains? exec-ids rid-inside)
                   (contains? known-ids rid-newer)
                   (contains? exec-ids rid-newer)
                   ;; Boundary (<= fin-epoch - safety) and older MUST be pruned
                   (not (contains? known-ids rid-boundary))
                   (not (contains? exec-ids rid-boundary))
                   (not (contains? known-ids rid-older))
                   (not (contains? exec-ids rid-older))
                   ;; Replay of just-inside receipt MUST still be rejected
                   (false? (:newly-staged? replay-inside))
                   ;; Strict set/order/epoch-map synchronization
                   (= known-ids (set known-ord))
                   (= exec-ids (set exec-ord))
                   (set/subset? (set (keys ep-map)) (set/union known-ids exec-ids))
                   (not (contains? ep-map rid-boundary))
                   (not (contains? ep-map rid-older))))))

;; =============================================================================
;; 3. Legacy snapshot stamping invariant (Preflight-6 Addendum)
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.1 Preflight-6: Loading a legacy snapshot without :receipt-epochs stamps entries with finalized-epoch."}
  prop-s1-1-legacy-snapshot-stamping-on-load 40
  (prop/for-all [fin-epoch (gen/choose 200 5000)
                 safety (gen/choose 20 80)
                 n-legacy (gen/choose 1 15)]
                (let [legacy-rids (mapv #(str "legacy-rcpt-" %) (range n-legacy))
                      cfg (assoc schema/default-config
                                 :receipt-replay-safety-epochs safety
                                 :max-tracked-receipts 10000)
                      ;; Simulate a v0.23.24 legacy snapshot: bare-string orders, NO :receipt-epochs
                      legacy-snap {:epoch (+ fin-epoch 2)
                                   :last-executed-finalized-epoch fin-epoch
                                   :config cfg
                                   :known-receipt-order legacy-rids
                                   :executed-receipt-order legacy-rids}
                      encoded (fressian/encode legacy-snap)
                      hydrated (core-mesh/decode-snapshot-bytes encoded)
                      stamped-epochs (:receipt-epochs hydrated)
                      ;; Immediately pruning at fin-epoch must keep all legacy receipts
                      pruned-now (sm/prune-epoch-state hydrated (+ fin-epoch 2) cfg)
                      ;; Immediate replay must be rejected
                      replay-res (sm/stage-receipt pruned-now {:receipt-id (first legacy-rids)
                                                               :type :burn
                                                               :sender "alice"
                                                               :amount 10
                                                               :epoch fin-epoch})
                      ;; At fin-epoch + safety - 1, still retained
                      near-ep (+ fin-epoch (dec safety))
                      pruned-near (sm/prune-epoch-state
                                   (assoc pruned-now :last-executed-finalized-epoch near-ep :epoch (+ near-ep 2))
                                   (+ near-ep 2)
                                   cfg)
                      ;; At fin-epoch + safety, legacy receipts age out
                      ageout-ep (+ fin-epoch safety)
                      pruned-aged (sm/prune-epoch-state
                                   (assoc pruned-near :last-executed-finalized-epoch ageout-ep :epoch (+ ageout-ep 2))
                                   (+ ageout-ep 2)
                                   cfg)]
                  (and
                   ;; Every legacy receipt stamped with fin-epoch (never 0!)
                   (map? stamped-epochs)
                   (every? #(= fin-epoch (get stamped-epochs %)) legacy-rids)
                   ;; Immediate prune retains all legacy receipts
                   (= (set legacy-rids) (:known-receipt-ids pruned-now))
                   (= (set legacy-rids) (:executed-receipt-ids pruned-now))
                   ;; Immediate replay rejected
                   (false? (:newly-staged? replay-res))
                   ;; Survives until safety - 1
                   (= (set legacy-rids) (:known-receipt-ids pruned-near))
                   ;; Ages out at fin-epoch + safety
                   (empty? (:known-receipt-ids pruned-aged))
                   (empty? (:executed-receipt-ids pruned-aged))
                   (empty? (:known-receipt-order pruned-aged))
                   (empty? (:executed-receipt-order pruned-aged))
                   (empty? (:receipt-epochs pruned-aged))))))

;; =============================================================================
;; 4. :future-votes pruning invariant (S1.2)
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.2: :future-votes drops all entries with epoch <= finalized-epoch and dissocs empty buckets."}
  prop-s1-2-future-votes-pruned-to-future 50
  (prop/for-all [fin-epoch (gen/choose 5 500)
                 stale-offsets (gen/vector (gen/choose 0 50) 1 8)
                 future-offsets (gen/vector (gen/choose 1 50) 1 8)]
                (let [dummy-pk (byte-array 32 (byte 3))
                      lfb (streamlet/->Block fin-epoch "genesis" [] "v1" "aa")
                      lfb-hash (streamlet/hash-block lfb)
                      head (streamlet/->Block (+ fin-epoch 2) lfb-hash [] "v1" "bb")
                      head-hash (streamlet/hash-block head)
                      stale-fv (into {}
                                     (map-indexed
                                      (fn [i off]
                                        (let [ep (max 1 (- fin-epoch off))
                                              bh (str "stale-bh-" i)]
                                          [bh [{:vote (streamlet/->Vote bh ep (make-hex-id "" (+ 10 i)))
                                                :sender-pubkey-bytes dummy-pk}]]))
                                      stale-offsets))
                      future-fv (into {}
                                      (map-indexed
                                       (fn [i off]
                                         (let [ep (+ fin-epoch off)
                                               bh (str "future-bh-" i)]
                                           [bh [{:vote (streamlet/->Vote bh ep (make-hex-id "" (+ 200 i)))
                                                 :sender-pubkey-bytes dummy-pk}]]))
                                       future-offsets))
                      ;; Also include a mixed bucket with both stale and future votes
                      mixed-bh "mixed-bh"
                      mixed-votes [{:vote (streamlet/->Vote mixed-bh fin-epoch (make-hex-id "" 9001))
                                    :sender-pubkey-bytes dummy-pk}
                                   {:vote (streamlet/->Vote mixed-bh (inc fin-epoch) (make-hex-id "" 9002))
                                    :sender-pubkey-bytes dummy-pk}]
                      state {:epoch (+ fin-epoch 2)
                             :last-executed-finalized-epoch fin-epoch
                             :head-hash head-hash
                             :latest-finalized-block-hash lfb-hash
                             :blocks {lfb-hash lfb head-hash head}
                             :notarized-blocks #{lfb-hash head-hash}
                             :finalized-blocks #{lfb-hash}
                             :future-votes (assoc (merge stale-fv future-fv) mixed-bh mixed-votes)}
                      pruned (streamlet/prune-streamlet-state state)
                      fv (:future-votes pruned)
                      all-remaining-votes (mapcat val fv)]
                  (and
                   ;; Zero votes with epoch <= fin-epoch remain
                   (every? #(> (long (get-in % [:vote :epoch])) fin-epoch) all-remaining-votes)
                   ;; No empty buckets remain
                   (every? #(seq (val %)) fv)
                   ;; All stale-only buckets are gone
                   (every? #(not (contains? fv %)) (keys stale-fv))
                   ;; All strictly future buckets survive
                   (every? #(contains? fv %) (keys future-fv))
                   ;; Mixed bucket keeps only the > fin-epoch entry
                   (= 1 (count (get fv mixed-bh)))))))

(deftest test-s1-2-buffer-future-vote-drops-at-or-below-finalized-epoch
  (testing "Incoming :receive-vote for unknown block with epoch <= finalized-epoch is not buffered in :future-votes"
    (let [kp (crypto/generate-keypair)
          pk-hex (streamlet/bytes->hex (:public kp))
          lfb (streamlet/->Block 20 "genesis" [] pk-hex "aa")
          lfb-hash (streamlet/hash-block lfb)
          state {:epoch 22
                 :last-executed-finalized-epoch 20
                 :latest-finalized-block-hash lfb-hash
                 :head-hash lfb-hash
                 :blocks {lfb-hash lfb}
                 :validators [pk-hex]
                 :peers-map {pk-hex (:public kp)}
                 :future-votes {}}
          stale-sig (streamlet/bytes->hex (crypto/sign (:private kp) (fressian/utf8->bytes "unknown-old-bh")))
          fut-sig (streamlet/bytes->hex (crypto/sign (:private kp) (fressian/utf8->bytes "unknown-fut-bh")))
          stale-vote (streamlet/->Vote "unknown-old-bh" 20 stale-sig)
          fut-vote (streamlet/->Vote "unknown-fut-bh" 21 fut-sig)
          st1 (:state (streamlet/handle-streamlet-event state {:type :receive-vote
                                                               :vote stale-vote
                                                               :sender pk-hex}))
          st2 (:state (streamlet/handle-streamlet-event st1 {:type :receive-vote
                                                             :vote fut-vote
                                                             :sender pk-hex}))]
      (is (not (contains? (:future-votes st1) "unknown-old-bh"))
          "Stale vote with epoch <= finalized-epoch must not be buffered")
      (is (= 1 (count (get-in st2 [:future-votes "unknown-fut-bh"])))
          "Strictly future vote (> finalized-epoch) must be buffered"))))

;; =============================================================================
;; 5. :block-vote-proofs checkpoint invariant (S1.3)
;; =============================================================================

(defspec ^{:doc "BIP-027 S1.3: :block-vote-proofs retains only non-finalized blocks and :latest-finalized-block-hash for checkpoint proofs."}
  prop-s1-3-block-vote-proofs-pruned-except-nonfinalized-and-latest-finalized 40
  (prop/for-all [n-finalized (gen/choose 3 25)
                 n-nonfinalized (gen/choose 1 5)]
                (let [voters ["v1" "v2" "v3"]
                      total (+ n-finalized n-nonfinalized)
                      {:keys [blocks hashes]}
                      (reduce (fn [{:keys [parent blocks hashes]} ep]
                                (let [b (streamlet/->Block ep parent [] "v1" (make-hex-id "" ep))
                                      h (streamlet/hash-block b)]
                                  {:parent h
                                   :blocks (assoc blocks h b)
                                   :hashes (conj hashes h)}))
                              {:parent "genesis" :blocks {} :hashes []}
                              (range 1 (inc total)))
                      fin-hashes (subvec hashes 0 n-finalized)
                      nonfin-hashes (subvec hashes n-finalized)
                      latest-fin (last fin-hashes)
                      older-fin (butlast fin-hashes)
                      proofs (into {} (map (fn [h]
                                             (let [ep (:epoch (get blocks h))]
                                               [h (make-vote-map h ep voters)]))
                                           hashes))
                      state (-> (sm/init-state [] "v1" (assoc schema/default-config :validators voters))
                                (assoc :epoch total
                                       :blocks blocks
                                       :notarized-blocks (set hashes)
                                       :finalized-blocks (set fin-hashes)
                                       :executed-finalized-blocks (set fin-hashes)
                                       :latest-finalized-block-hash latest-fin
                                       :last-executed-finalized-epoch n-finalized
                                       :head-hash (last hashes)
                                       :block-vote-proofs proofs))
                      pruned (streamlet/prune-block-vote-proofs (streamlet/prune-streamlet-state state))
                      pruned-proofs (:block-vote-proofs pruned)
                      checkpoint (sm/build-checkpoint-snapshot pruned)]
                  (and
                   ;; All older finalized block proofs are pruned
                   (every? #(not (contains? pruned-proofs %)) older-fin)
                   ;; Latest finalized block proof is retained
                   (contains? pruned-proofs latest-fin)
                   ;; All non-finalized block proofs are retained
                   (every? #(contains? pruned-proofs %) nonfin-hashes)
                   ;; build-state-checkpoint produces non-empty :notarization-proofs for latest-fin
                   (= (count voters) (count (:notarization-proofs checkpoint)))))))

;; =============================================================================
;; 6. :blocks retention constant verified against catchup horizon (S1.4)
;; =============================================================================

(deftest test-s1-4-named-constants-and-catchup-horizon
  (testing "Named S1 retention constants satisfy catchup & replay invariants"
    (is (pos-int? streamlet/default-streamlet-retention-epochs))
    (is (>= streamlet/default-streamlet-retention-epochs streamlet/max-epoch-catchup-delta)
        "Block retention must be >= max-epoch-catchup-delta")
    (is (>= streamlet/default-streamlet-retention-epochs streamlet/default-max-ancestor-sync-depth)
        "Block retention must be >= default-max-ancestor-sync-depth")
    (is (<= streamlet/default-streamlet-retention-epochs 64)
        "Block retention tightened to catchup horizon (64 epochs) to keep snapshot < 1 MB")
    (is (pos-int? sm/default-receipt-replay-safety-epochs))
    (is (> sm/default-receipt-replay-safety-epochs sm/max-receipt-age-epochs)
        "Receipt replay safety window must strictly exceed max-receipt-age-epochs (64)")))

;; =============================================================================
;; 7. Rollback-compatibility invariant
;; =============================================================================

(defspec ^{:doc "BIP-027 S1: Pruned v0.23.25 snapshot decodes cleanly through core/mesh hydration with bare-string receipt orders."}
  prop-s1-rollback-compatible-snapshot-decode 40
  (prop/for-all [fin-epoch (gen/choose 100 1000)
                 n-rcpts (gen/choose 1 20)]
                (let [rids (mapv #(str "rcpt-" fin-epoch "-" %) (range n-rcpts))
                      state (-> (sm/init-state [] "v1" schema/default-config)
                                (assoc :epoch (+ fin-epoch 2)
                                       :last-executed-finalized-epoch fin-epoch
                                       :known-receipt-ids (set rids)
                                       :known-receipt-order rids
                                       :executed-receipt-ids (set rids)
                                       :executed-receipt-order rids
                                       :receipt-epochs (into {} (map (fn [r] [r fin-epoch]) rids))))
                      encoded (core-mesh/encode-snapshot-bytes state)
                      ;; Decode through standard path
                      decoded (core-mesh/decode-snapshot-bytes encoded)
                      ;; Simulate v0.23.24 reader ignoring :receipt-epochs
                      raw-map (fressian/read-standard-fressian encoded)
                      v24-hydrated (core-mesh/restore-unserializable-state (dissoc raw-map :receipt-epochs))]
                  (and
                   ;; Bare-string vector shape on wire/disk
                   (vector? (:known-receipt-order raw-map))
                   (vector? (:executed-receipt-order raw-map))
                   (every? string? (:known-receipt-order raw-map))
                   (every? string? (:executed-receipt-order raw-map))
                   ;; Derived ID sets stripped on disk, reconstructed accurately on load
                   (not (contains? raw-map :known-receipt-ids))
                   (not (contains? raw-map :executed-receipt-ids))
                   (= (set rids) (:known-receipt-ids decoded))
                   (= (set rids) (:executed-receipt-ids decoded))
                   (= (set rids) (:known-receipt-ids v24-hydrated))
                   (= (set rids) (:executed-receipt-ids v24-hydrated))))))
