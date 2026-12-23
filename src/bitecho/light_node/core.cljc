(ns bitecho.light-node.core
  "Zero-logic pure `def` compatibility shim for `bitecho.light-node.core` (BIP-059-S6-final).
   All protocol logic lives in `bitecho.hub.*` (including `bitecho.hub.dispatch`).
   Retained through Wave 17 so the 156 existing test namespaces and Wave 17B's
   `bitecho.shell.light-node-shared` stay green; slated for deletion in Wave 18."
  (:require [bitecho.hub.airgap :as hub-airgap]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as hub-wire]))

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.persistence`
;; -----------------------------------------------------------------------------

(def freeze-payload
  "Delegates to `hub-pers/freeze-payload`."
  hub-pers/freeze-payload)
(def thaw-payload
  "Delegates to `hub-pers/thaw-payload`."
  hub-pers/thaw-payload)
(def invalidate-stale-p2p-sessions
  "Delegates to `hub-pers/invalidate-stale-p2p-sessions`."
  hub-pers/invalidate-stale-p2p-sessions)
(def inline-blob-state-keys
  "Delegates to `hub-pers/inline-blob-state-keys`."
  hub-pers/inline-blob-state-keys)
(def sanitize-core-state-for-persistence
  "Delegates to `hub-pers/sanitize-core-state-for-persistence`."
  hub-pers/sanitize-core-state-for-persistence)
(def strip-sensitive-keys
  "Delegates to `hub-pers/strip-sensitive-keys`."
  hub-pers/strip-sensitive-keys)
(def extract-legacy-inline-blobs
  "Delegates to `hub-pers/extract-legacy-inline-blobs`."
  hub-pers/extract-legacy-inline-blobs)
(def dedup-light-state-for-persistence
  "Delegates to `hub-pers/dedup-light-state-for-persistence`."
  hub-pers/dedup-light-state-for-persistence)
(def hydrate-light-state-after-decode
  "Delegates to `hub-pers/hydrate-light-state-after-decode`."
  hub-pers/hydrate-light-state-after-decode)
(def should-attempt-inband-chain-state-fallback?
  "Delegates to `hub-pers/should-attempt-inband-chain-state-fallback?`."
  hub-pers/should-attempt-inband-chain-state-fallback?)
(def bootstrap-relay-urls
  "Delegates to `hub-pers/bootstrap-relay-urls`."
  hub-pers/bootstrap-relay-urls)
(def encode-light-state
  "Delegates to `hub-pers/encode-light-state`."
  hub-pers/encode-light-state)
(def legacy-v0238-state?
  "Delegates to `hub-pers/legacy-v0238-state?`."
  hub-pers/legacy-v0238-state?)
(def migrate-light-state
  "Delegates to `hub-pers/migrate-light-state`."
  hub-pers/migrate-light-state)
(def decode-light-state
  "Delegates to `hub-pers/decode-light-state`."
  hub-pers/decode-light-state)
(def current-wire-version
  "Delegates to `hub-pers/current-wire-version`."
  hub-pers/current-wire-version)
(def min-supported-wire-version
  "Delegates to `hub-pers/min-supported-wire-version`."
  hub-pers/min-supported-wire-version)
(def max-supported-wire-version
  "Delegates to `hub-pers/max-supported-wire-version`."
  hub-pers/max-supported-wire-version)
(def current-wire-format
  "Delegates to `hub-pers/current-wire-format`."
  hub-pers/current-wire-format)
(def supported-wire-formats
  "Delegates to `hub-pers/supported-wire-formats`."
  hub-pers/supported-wire-formats)
(def reserved-wire-formats
  "Delegates to `hub-pers/reserved-wire-formats`."
  hub-pers/reserved-wire-formats)
(def rolling-upgrade-compatible?
  "Delegates to `hub-pers/rolling-upgrade-compatible?`."
  hub-pers/rolling-upgrade-compatible?)
(def check-wire-format-compatibility
  "Delegates to `hub-pers/check-wire-format-compatibility`."
  hub-pers/check-wire-format-compatibility)
(def check-wire-version-compatibility
  "Delegates to `hub-pers/check-wire-version-compatibility`."
  hub-pers/check-wire-version-compatibility)
(def safe-map-get
  "Delegates to `hub-pers/safe-map-get`."
  hub-pers/safe-map-get)
(def delivery-ring-max-entries
  "Delegates to `hub-pers/delivery-ring-max-entries`."
  hub-pers/delivery-ring-max-entries)
(def delivery-ring-max-entry-bytes
  "Delegates to `hub-pers/delivery-ring-max-entry-bytes`."
  hub-pers/delivery-ring-max-entry-bytes)
(def broadcast-seen-max-entries
  "Delegates to `hub-pers/broadcast-seen-max-entries`."
  hub-pers/broadcast-seen-max-entries)
(def inbox-max-entries
  "Delegates to `hub-pers/inbox-max-entries`."
  hub-pers/inbox-max-entries)
(def default-unacked-age-threshold-ms
  "Delegates to `hub-pers/default-unacked-age-threshold-ms`."
  hub-pers/default-unacked-age-threshold-ms)
(def eviction-reasons
  "Delegates to `hub-pers/eviction-reasons`."
  hub-pers/eviction-reasons)
(def suppression-reasons
  "Delegates to `hub-pers/suppression-reasons`."
  hub-pers/suppression-reasons)
(def initial-delivery-telemetry
  "Delegates to `hub-pers/initial-delivery-telemetry`."
  hub-pers/initial-delivery-telemetry)
(def default-subscribed-subnets
  "Delegates to `hub-pers/default-subscribed-subnets`."
  hub-pers/default-subscribed-subnets)
(def default-max-offer-epoch-skew
  "Delegates to `hub-pers/default-max-offer-epoch-skew`."
  hub-pers/default-max-offer-epoch-skew)
(def effective-wire-epoch-skew-limit
  "Delegates to `hub-pers/effective-wire-epoch-skew-limit`."
  hub-pers/effective-wire-epoch-skew-limit)
(def init-light-state
  "Delegates to `hub-pers/init-light-state`."
  hub-pers/init-light-state)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.common`
;; -----------------------------------------------------------------------------

(def wrap-agent-event
  "Delegates to `hub-common/wrap-agent-event`."
  hub-common/wrap-agent-event)
(def build-gossip-envelope
  "Delegates to `hub-common/build-gossip-envelope`."
  hub-common/build-gossip-envelope)
(def effective-signaling-burn-floor
  "Delegates to `hub-common/effective-signaling-burn-floor`."
  hub-common/effective-signaling-burn-floor)
(def valid-pubkey-hex?
  "Delegates to `hub-common/valid-pubkey-hex?`."
  hub-common/valid-pubkey-hex?)
(def normalize-pubkey-hex
  "Delegates to `hub-common/normalize-pubkey-hex`."
  hub-common/normalize-pubkey-hex)
(def valid-petname?
  "Delegates to `hub-common/valid-petname?`."
  hub-common/valid-petname?)
(def normalize-petname
  "Delegates to `hub-common/normalize-petname`."
  hub-common/normalize-petname)
(def pubkey->petname
  "Delegates to `hub-common/pubkey->petname`."
  hub-common/pubkey->petname)
(def petname->pubkey
  "Delegates to `hub-common/petname->pubkey`."
  hub-common/petname->pubkey)
(def resolve-counterparty
  "Delegates to `hub-common/resolve-counterparty`."
  hub-common/resolve-counterparty)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.identity`
;; -----------------------------------------------------------------------------

(def valid-directory-path?
  "Delegates to `hub-identity/valid-directory-path?`."
  hub-identity/valid-directory-path?)
(def normalize-directory-path
  "Delegates to `hub-identity/normalize-directory-path`."
  hub-identity/normalize-directory-path)
(def create-directory-pop
  "Delegates to `hub-identity/create-directory-pop`."
  hub-identity/create-directory-pop)
(def verify-directory-pop
  "Delegates to `hub-identity/verify-directory-pop`."
  hub-identity/verify-directory-pop)
(def validate-directory-register-request
  "Delegates to `hub-identity/validate-directory-register-request`."
  hub-identity/validate-directory-register-request)
(def sign-directory-descriptor
  "Delegates to `hub-identity/sign-directory-descriptor`."
  hub-identity/sign-directory-descriptor)
(def directory-descriptor->wire-map
  "Delegates to `hub-identity/directory-descriptor->wire-map`."
  hub-identity/directory-descriptor->wire-map)
(def default-directory-descriptor-ttl-epochs
  "Delegates to `hub-identity/default-directory-descriptor-ttl-epochs`."
  hub-identity/default-directory-descriptor-ttl-epochs)
(def countersign-directory-pop
  "Delegates to `hub-identity/countersign-directory-pop`."
  hub-identity/countersign-directory-pop)
(def verify-directory-descriptor
  "Delegates to `hub-identity/verify-directory-descriptor`."
  hub-identity/verify-directory-descriptor)
(def check-directory-suite-compatibility
  "Delegates to `hub-identity/check-directory-suite-compatibility`."
  hub-identity/check-directory-suite-compatibility)
(def parse-directory-descriptor-text
  "Delegates to `hub-identity/parse-directory-descriptor-text`."
  hub-identity/parse-directory-descriptor-text)
(def split-qualified-directory-name
  "Delegates to `hub-identity/split-qualified-directory-name`."
  hub-identity/split-qualified-directory-name)
(def resolve-trusted-directory-pubkeys
  "Delegates to `hub-identity/resolve-trusted-directory-pubkeys`."
  hub-identity/resolve-trusted-directory-pubkeys)
(def commit-directory-register-outcome
  "Delegates to `hub-identity/commit-directory-register-outcome`."
  hub-identity/commit-directory-register-outcome)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.economy`
;; -----------------------------------------------------------------------------

(def create-dac
  "Delegates to `hub-econ/create-dac`."
  hub-econ/create-dac)
(def create-dac-revocation
  "Delegates to `hub-econ/create-dac-revocation`."
  hub-econ/create-dac-revocation)
(def verify-dac-revocation
  "Delegates to `hub-econ/verify-dac-revocation`."
  hub-econ/verify-dac-revocation)
(def verify-dac
  "Delegates to `hub-econ/verify-dac`."
  hub-econ/verify-dac)
(def gross-up-vault-dac-draw
  "Delegates to `hub-econ/gross-up-vault-dac-draw`."
  hub-econ/gross-up-vault-dac-draw)
(def attach-event-principal-proof
  "Delegates to `hub-econ/attach-event-principal-proof`."
  hub-econ/attach-event-principal-proof)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.sync`
;; -----------------------------------------------------------------------------

(def canonical-vault-spend-dac-entry-str
  "Delegates to `hub-sync/canonical-vault-spend-dac-entry-str`."
  hub-sync/canonical-vault-spend-dac-entry-str)
(def canonical-chain-state-snapshot-str
  "Delegates to `hub-sync/canonical-chain-state-snapshot-str`."
  hub-sync/canonical-chain-state-snapshot-str)
(def sign-chain-state-snapshot
  "Delegates to `hub-sync/sign-chain-state-snapshot`."
  hub-sync/sign-chain-state-snapshot)
(def trusted-validators-for-epoch
  "Delegates to `hub-sync/trusted-validators-for-epoch`."
  hub-sync/trusted-validators-for-epoch)
(def verify-chain-state-snapshot
  "Delegates to `hub-sync/verify-chain-state-snapshot`."
  hub-sync/verify-chain-state-snapshot)
(def verify-chain-state-quorum
  "Delegates to `hub-sync/verify-chain-state-quorum`."
  hub-sync/verify-chain-state-quorum)
(def evaluate-auto-sync-stall
  "Delegates to `hub-sync/evaluate-auto-sync-stall`."
  hub-sync/evaluate-auto-sync-stall)
(def apply-verified-chain-state-snapshot
  "Delegates to `hub-sync/apply-verified-chain-state-snapshot`."
  hub-sync/apply-verified-chain-state-snapshot)
(def build-chain-state-query-envelope
  "Delegates to `hub-sync/build-chain-state-query-envelope`."
  hub-sync/build-chain-state-query-envelope)
(def prepare-faucet-claim
  "Delegates to `hub-sync/prepare-faucet-claim`."
  hub-sync/prepare-faucet-claim)
(def commit-faucet-claim-outcome
  "Delegates to `hub-sync/commit-faucet-claim-outcome`."
  hub-sync/commit-faucet-claim-outcome)
(def exec-bounties
  "Delegates to `hub-sync/exec-bounties`."
  hub-sync/exec-bounties)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.messaging`
;; -----------------------------------------------------------------------------

(def effective-broadcast-burn-floor
  "Delegates to `hub-msg/effective-broadcast-burn-floor`."
  hub-msg/effective-broadcast-burn-floor)
(def resolve-session-id
  "Delegates to `hub-msg/resolve-session-id`."
  hub-msg/resolve-session-id)
(def compute-session-id
  "Delegates to `hub-msg/compute-session-id`."
  hub-msg/compute-session-id)
(def parse-p2p-candidate
  "Delegates to `hub-msg/parse-p2p-candidate`."
  hub-msg/parse-p2p-candidate)
(def canonical-p2p-signal-str
  "Delegates to `hub-msg/canonical-p2p-signal-str`."
  hub-msg/canonical-p2p-signal-str)
(def compute-broadcast-msg-id
  "Delegates to `hub-msg/compute-broadcast-msg-id`."
  hub-msg/compute-broadcast-msg-id)
(def canonical-broadcast-str
  "Delegates to `hub-msg/canonical-broadcast-str`."
  hub-msg/canonical-broadcast-str)
(def build-p2p-hub-relay-envelope
  "Delegates to `hub-msg/build-p2p-hub-relay-envelope`."
  hub-msg/build-p2p-hub-relay-envelope)
(def resolve-effective-p2p-transport
  "Delegates to `hub-msg/resolve-effective-p2p-transport`."
  hub-msg/resolve-effective-p2p-transport)
(def refresh-host-p2p-candidates
  "Delegates to `hub-msg/refresh-host-p2p-candidates`."
  hub-msg/refresh-host-p2p-candidates)
(def private-or-mdns-candidate?
  "Delegates to `hub-msg/private-or-mdns-candidate?`."
  hub-msg/private-or-mdns-candidate?)
(def append-delivery-ring-entry
  "Delegates to `hub-msg/append-delivery-ring-entry`."
  hub-msg/append-delivery-ring-entry)
(def record-suppression
  "Delegates to `hub-msg/record-suppression`."
  hub-msg/record-suppression)
(def record-broadcast-seen
  "Delegates to `hub-msg/record-broadcast-seen`."
  hub-msg/record-broadcast-seen)
(def append-bounded-inbox
  "Delegates to `hub-msg/append-bounded-inbox`."
  hub-msg/append-bounded-inbox)
(def rollback-failed-broadcast
  "Delegates to `hub-msg/rollback-failed-broadcast`."
  hub-msg/rollback-failed-broadcast)
(def handle-p2p-connection-failure
  "Delegates to `hub-msg/handle-p2p-connection-failure`."
  hub-msg/handle-p2p-connection-failure)
(def subnet-encrypted-members?
  "Delegates to `hub-msg/subnet-encrypted-members?`."
  hub-msg/subnet-encrypted-members?)
(def subnet-reject-cleartext?
  "Delegates to `hub-msg/subnet-reject-cleartext?`."
  hub-msg/subnet-reject-cleartext?)
(def resolve-outbound-broadcast-epoch-key
  "Delegates to `hub-msg/resolve-outbound-broadcast-epoch-key`."
  hub-msg/resolve-outbound-broadcast-epoch-key)
(def plan-keybox-boot-hydration
  "Delegates to `hub-msg/plan-keybox-boot-hydration`."
  hub-msg/plan-keybox-boot-hydration)
(def prepare-broadcast
  "Delegates to `hub-msg/prepare-broadcast`."
  hub-msg/prepare-broadcast)
(def build-session-ack-envelope
  "Delegates to `hub-msg/build-session-ack-envelope`."
  hub-msg/build-session-ack-envelope)
(def handle-wire-p2p-offer
  "Delegates to `hub-msg/handle-wire-p2p-offer`."
  hub-msg/handle-wire-p2p-offer)
(def handle-wire-broadcast
  "Delegates to `hub-msg/handle-wire-broadcast`."
  hub-msg/handle-wire-broadcast)
(def handle-wire-encrypted-broadcast
  "Delegates to `hub-msg/handle-wire-encrypted-broadcast`."
  hub-msg/handle-wire-encrypted-broadcast)
(def resolve-keybox-trusted-stewards
  "Delegates to `hub-msg/resolve-keybox-trusted-stewards`."
  hub-msg/resolve-keybox-trusted-stewards)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.session`
;; -----------------------------------------------------------------------------

(def build-home-set-envelope
  "Delegates to `hub-session/build-home-set-envelope`."
  hub-session/build-home-set-envelope)
(def resolve-offer-network-uri
  "Delegates to `hub-session/resolve-offer-network-uri`."
  hub-session/resolve-offer-network-uri)
(def compute-offer-hash
  "Delegates to `hub-session/compute-offer-hash`."
  hub-session/compute-offer-hash)
(def matching-offer-hash?
  "Delegates to `hub-session/matching-offer-hash?`."
  hub-session/matching-offer-hash?)
(def canonical-rendezvous-header-str
  "Delegates to `hub-session/canonical-rendezvous-header-str`."
  hub-session/canonical-rendezvous-header-str)
(def canonical-rendezvous-ack-str
  "Delegates to `hub-session/canonical-rendezvous-ack-str`."
  hub-session/canonical-rendezvous-ack-str)
(def canonical-rendezvous-reveal-str
  "Delegates to `hub-session/canonical-rendezvous-reveal-str`."
  hub-session/canonical-rendezvous-reveal-str)
(def record-eviction
  "Delegates to `hub-session/record-eviction`."
  hub-session/record-eviction)
(def prepare-send
  "Delegates to `hub-session/prepare-send`."
  hub-session/prepare-send)
(def handle-wire-offer
  "Delegates to `hub-session/handle-wire-offer`."
  hub-session/handle-wire-offer)
(def handle-wire-accept
  "Delegates to `hub-session/handle-wire-accept`."
  hub-session/handle-wire-accept)
(def build-unacked-replay-envelopes
  "Delegates to `hub-session/build-unacked-replay-envelopes`."
  hub-session/build-unacked-replay-envelopes)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.ops`
;; -----------------------------------------------------------------------------

(def compute-unacked-aged-count
  "Delegates to `hub-ops/compute-unacked-aged-count`."
  hub-ops/compute-unacked-aged-count)
(def waitable-event-types
  "Delegates to `hub-ops/waitable-event-types`."
  hub-ops/waitable-event-types)
(def classify-wait-filter-drop-reason
  "Delegates to `hub-ops/classify-wait-filter-drop-reason`."
  hub-ops/classify-wait-filter-drop-reason)
(def event-matches-wait-filter?
  "Delegates to `hub-ops/event-matches-wait-filter?`."
  hub-ops/event-matches-wait-filter?)
(def exec-status
  "Delegates to `hub-ops/exec-status`."
  hub-ops/exec-status)
(def actionable-event-types
  "Delegates to `hub-ops/actionable-event-types`."
  hub-ops/actionable-event-types)
(def exec-wait
  "Delegates to `hub-ops/exec-wait`."
  hub-ops/exec-wait)
(def prepare-statusz-query
  "Delegates to `hub-ops/prepare-statusz-query`."
  hub-ops/prepare-statusz-query)
(def resolve-statusz-target-node
  "Delegates to `hub-ops/resolve-statusz-target-node`."
  hub-ops/resolve-statusz-target-node)
(def format-statusz-response
  "Delegates to `hub-ops/format-statusz-response`."
  hub-ops/format-statusz-response)
(def plan-command-effects
  "Delegates to `hub-ops/plan-command-effects`."
  hub-ops/plan-command-effects)
(def current-state-schema-version
  "Delegates to `hub-ops/current-state-schema-version`."
  hub-ops/current-state-schema-version)
(def migrate-light-state-schema
  "Delegates to `hub-ops/migrate-light-state-schema`."
  hub-ops/migrate-light-state-schema)
(def record-events-cursor
  "Delegates to `hub-ops/record-events-cursor`."
  hub-ops/record-events-cursor)
(def apply-mode-b-query-result
  "Delegates to `hub-ops/apply-mode-b-query-result`."
  hub-ops/apply-mode-b-query-result)
(def vcs-blob-bytes
  "Delegates to `hub-ops/vcs-blob-bytes`."
  hub-ops/vcs-blob-bytes)
(def vcs-cmd-tokens
  "Delegates to `hub-ops/vcs-cmd-tokens`."
  hub-ops/vcs-cmd-tokens)
(def vcs-fail-response
  "Delegates to `hub-ops/vcs-fail-response`."
  hub-ops/vcs-fail-response)
(def commit-vcs-write-outcome
  "Delegates to `hub-ops/commit-vcs-write-outcome`."
  hub-ops/commit-vcs-write-outcome)
(def build-peer-rpc-snapshot
  "Delegates to `hub-ops/build-peer-rpc-snapshot`."
  hub-ops/build-peer-rpc-snapshot)
(def default-peer-rpc-timeout-ms
  "Delegates to `hub-ops/default-peer-rpc-timeout-ms`."
  hub-ops/default-peer-rpc-timeout-ms)
(def verified-member-subnets-for-peer
  "Delegates to `hub-ops/verified-member-subnets-for-peer`."
  hub-ops/verified-member-subnets-for-peer)
(def seed-mealy-rpc-policy
  "Delegates to `hub-ops/seed-mealy-rpc-policy`."
  hub-ops/seed-mealy-rpc-policy)
(def enable-peer-devops-admin-policy
  "Delegates to `hub-ops/enable-peer-devops-admin-policy`."
  hub-ops/enable-peer-devops-admin-policy)
(def enable-plugin-rpc-policy
  "Delegates to `hub-ops/enable-plugin-rpc-policy`."
  hub-ops/enable-plugin-rpc-policy)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.airgap`
;; -----------------------------------------------------------------------------

(def verify-and-strip-chunk-prefixes
  "Delegates to `hub-airgap/verify-and-strip-chunk-prefixes`."
  hub-airgap/verify-and-strip-chunk-prefixes)
(def strip-chunk-prefixes
  "Delegates to `hub-airgap/strip-chunk-prefixes`."
  hub-airgap/strip-chunk-prefixes)
(def parse-poll-payloads
  "Delegates to `hub-airgap/parse-poll-payloads`."
  hub-airgap/parse-poll-payloads)
(def build-ack-request-map
  "Delegates to `hub-airgap/build-ack-request-map`."
  hub-airgap/build-ack-request-map)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.storage`
;; -----------------------------------------------------------------------------

(def commit-storage-put-outcome
  "Delegates to `hub-storage/commit-storage-put-outcome`."
  hub-storage/commit-storage-put-outcome)
(def infer-artifact-media-type
  "Delegates to `hub-storage/infer-artifact-media-type`."
  hub-storage/infer-artifact-media-type)
(def commit-artifact-put-outcome
  "Delegates to `hub-storage/commit-artifact-put-outcome`."
  hub-storage/commit-artifact-put-outcome)
(def plan-artifact-get-pointer-sync
  "Delegates to `hub-storage/plan-artifact-get-pointer-sync`."
  hub-storage/plan-artifact-get-pointer-sync)
(def extract-verified-remote-pointer-seq
  "Delegates to `hub-storage/extract-verified-remote-pointer-seq`."
  hub-storage/extract-verified-remote-pointer-seq)
(def merge-artifact-put-remote-seq
  "Delegates to `hub-storage/merge-artifact-put-remote-seq`."
  hub-storage/merge-artifact-put-remote-seq)
(def plan-pointer-readthrough
  "Delegates to `hub-storage/plan-pointer-readthrough`."
  hub-storage/plan-pointer-readthrough)
(def matching-capability-entry?
  "Delegates to `hub-storage/matching-capability-entry?`."
  hub-storage/matching-capability-entry?)
(def hydrate-fetched-pointer-and-blob
  "Delegates to `hub-storage/hydrate-fetched-pointer-and-blob`."
  hub-storage/hydrate-fetched-pointer-and-blob)
(def hydrate-fetched-artifact-pointer
  "Delegates to `hub-storage/hydrate-fetched-artifact-pointer`."
  hub-storage/hydrate-fetched-artifact-pointer)
(def hydrate-fetched-storage-pointer
  "Delegates to `hub-storage/hydrate-fetched-storage-pointer`."
  hub-storage/hydrate-fetched-storage-pointer)
(def max-artifact-list-readthrough-entries
  "Delegates to `hub-storage/max-artifact-list-readthrough-entries`."
  hub-storage/max-artifact-list-readthrough-entries)
(def hydrate-fetched-artifact-list
  "Delegates to `hub-storage/hydrate-fetched-artifact-list`."
  hub-storage/hydrate-fetched-artifact-list)
(def hydrate-fetched-storage-list
  "Delegates to `hub-storage/hydrate-fetched-storage-list`."
  hub-storage/hydrate-fetched-storage-list)
(def max-capability-list-readthrough-entries
  "Delegates to `hub-storage/max-capability-list-readthrough-entries`."
  hub-storage/max-capability-list-readthrough-entries)
(def plan-capability-list-readthrough-entries
  "Delegates to `hub-storage/plan-capability-list-readthrough-entries`."
  hub-storage/plan-capability-list-readthrough-entries)
(def permanent-relay-send-error?
  "Delegates to `hub-storage/permanent-relay-send-error?`."
  hub-storage/permanent-relay-send-error?)
(def classify-relay-send-result
  "Delegates to `hub-storage/classify-relay-send-result`."
  hub-storage/classify-relay-send-result)
(def hydrate-fetched-artifact-blob
  "Delegates to `hub-storage/hydrate-fetched-artifact-blob`."
  hub-storage/hydrate-fetched-artifact-blob)
(def extract-publishable-pointer-artifact
  "Delegates to `hub-storage/extract-publishable-pointer-artifact`."
  hub-storage/extract-publishable-pointer-artifact)
(def commit-pointer-replication-outcome
  "Delegates to `hub-storage/commit-pointer-replication-outcome`."
  hub-storage/commit-pointer-replication-outcome)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.wire-ingress`
;; -----------------------------------------------------------------------------

(def unwrap-wire-message
  "Delegates to `hub-wire/unwrap-wire-message`."
  hub-wire/unwrap-wire-message)
(def handle-wire-chain-state-snapshot
  "Delegates to `hub-wire/handle-wire-chain-state-snapshot`."
  hub-wire/handle-wire-chain-state-snapshot)
(def replication-pointer-verify-ctx
  "Delegates to `hub-wire/replication-pointer-verify-ctx`."
  hub-wire/replication-pointer-verify-ctx)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.federation`
;; -----------------------------------------------------------------------------

(def init-multi-subnet-multiplexer
  "Delegates to `hub-fed/init-multi-subnet-multiplexer`."
  hub-fed/init-multi-subnet-multiplexer)
(def register-subnet-instance
  "Delegates to `hub-fed/register-subnet-instance`."
  hub-fed/register-subnet-instance)
(def remove-subnet-instance
  "Delegates to `hub-fed/remove-subnet-instance`."
  hub-fed/remove-subnet-instance)
(def normalize-nodes-for-bootstrap
  "Delegates to `hub-fed/normalize-nodes-for-bootstrap`."
  hub-fed/normalize-nodes-for-bootstrap)
(def canonical-bootstrap-payload
  "Delegates to `hub-fed/canonical-bootstrap-payload`."
  hub-fed/canonical-bootstrap-payload)
(def sign-bootstrap-descriptor
  "Delegates to `hub-fed/sign-bootstrap-descriptor`."
  hub-fed/sign-bootstrap-descriptor)
(def verify-bootstrap-descriptor
  "Delegates to `hub-fed/verify-bootstrap-descriptor`."
  hub-fed/verify-bootstrap-descriptor)
(def format-bootstrap-txt-pure
  "Delegates to `hub-fed/format-bootstrap-txt-pure`."
  hub-fed/format-bootstrap-txt-pure)
(def parse-bootstrap-descriptor-pure
  "Delegates to `hub-fed/parse-bootstrap-descriptor-pure`."
  hub-fed/parse-bootstrap-descriptor-pure)
(def verify-federated-domain-bootstrap
  "Delegates to `hub-fed/verify-federated-domain-bootstrap`."
  hub-fed/verify-federated-domain-bootstrap)
(def build-subnet-advertisement
  "Delegates to `hub-fed/build-subnet-advertisement`."
  hub-fed/build-subnet-advertisement)
(def parse-subnet-advertisement
  "Delegates to `hub-fed/parse-subnet-advertisement`."
  hub-fed/parse-subnet-advertisement)
(def set-service-offer
  "Delegates to `hub-fed/set-service-offer`."
  hub-fed/set-service-offer)
(def queue-incoming-offer
  "Delegates to `hub-fed/queue-incoming-offer`."
  hub-fed/queue-incoming-offer)
(def approve-offer
  "Delegates to `hub-fed/approve-offer`."
  hub-fed/approve-offer)
(def deny-offer
  "Delegates to `hub-fed/deny-offer`."
  hub-fed/deny-offer)
(def register-supervised-agent
  "Delegates to `hub-fed/register-supervised-agent`."
  hub-fed/register-supervised-agent)
(def log-agent-activity
  "Delegates to `hub-fed/log-agent-activity`."
  hub-fed/log-agent-activity)
(def pause-agent
  "Delegates to `hub-fed/pause-agent`."
  hub-fed/pause-agent)
(def resume-agent
  "Delegates to `hub-fed/resume-agent`."
  hub-fed/resume-agent)
(def revoke-agent-dac
  "Delegates to `hub-fed/revoke-agent-dac`."
  hub-fed/revoke-agent-dac)
(def sanitize-anchor-state-for-persistence
  "Delegates to `hub-fed/sanitize-anchor-state-for-persistence`."
  hub-fed/sanitize-anchor-state-for-persistence)
(def create-team-call-subnet
  "Delegates to `hub-fed/create-team-call-subnet`."
  hub-fed/create-team-call-subnet)
(def anchor-dashboard-view
  "Delegates to `hub-fed/anchor-dashboard-view`."
  hub-fed/anchor-dashboard-view)

;; -----------------------------------------------------------------------------
;; Delegated Shims -> `bitecho.hub.dispatch`
;; -----------------------------------------------------------------------------

(def build-principal-rotate-envelope
  "Delegates to `hub-dispatch/build-principal-rotate-envelope`."
  hub-dispatch/build-principal-rotate-envelope)
(def effective-subscribed-subnets
  "Delegates to `hub-dispatch/effective-subscribed-subnets`."
  hub-dispatch/effective-subscribed-subnets)
(def reconcile-startup-subnet-id
  "Delegates to `hub-dispatch/reconcile-startup-subnet-id`."
  hub-dispatch/reconcile-startup-subnet-id)
(def calculate-reconnect-backoff-ms
  "Delegates to `hub-dispatch/calculate-reconnect-backoff-ms`."
  hub-dispatch/calculate-reconnect-backoff-ms)
(def should-auto-reoffer?
  "Delegates to `hub-dispatch/should-auto-reoffer?`."
  hub-dispatch/should-auto-reoffer?)
(def record-reoffer-attempt
  "Delegates to `hub-dispatch/record-reoffer-attempt`."
  hub-dispatch/record-reoffer-attempt)
(def reset-reoffer-attempts
  "Delegates to `hub-dispatch/reset-reoffer-attempts`."
  hub-dispatch/reset-reoffer-attempts)
(def check-peer-silence-alerts
  "Delegates to `hub-dispatch/check-peer-silence-alerts`."
  hub-dispatch/check-peer-silence-alerts)
(def detect-relay-broadcast-gap
  "Delegates to `hub-dispatch/detect-relay-broadcast-gap`."
  hub-dispatch/detect-relay-broadcast-gap)
(def retransmit-unacked-outbox
  "Delegates to `hub-dispatch/retransmit-unacked-outbox`."
  hub-dispatch/retransmit-unacked-outbox)
(def commit-delivery-outcome
  "Delegates to `hub-dispatch/commit-delivery-outcome`."
  hub-dispatch/commit-delivery-outcome)
(def bump-peer-rpc-generation
  "Delegates to `hub-dispatch/bump-peer-rpc-generation`."
  hub-dispatch/bump-peer-rpc-generation)
(def enqueue-actionable-events
  "Delegates to `hub-dispatch/enqueue-actionable-events`."
  hub-dispatch/enqueue-actionable-events)
(def prepare-storage-put
  "Delegates to `hub-dispatch/prepare-storage-put`."
  hub-dispatch/prepare-storage-put)
(def prepare-artifact-put
  "Delegates to `hub-dispatch/prepare-artifact-put`."
  hub-dispatch/prepare-artifact-put)
(def exec-artifact-revoke
  "Delegates to `hub-dispatch/exec-artifact-revoke`."
  hub-dispatch/exec-artifact-revoke)
(def prepare-vcs-write
  "Delegates to `hub-dispatch/prepare-vcs-write`."
  hub-dispatch/prepare-vcs-write)
(def sweep-expired-peer-rpc-pending
  "Delegates to `hub-dispatch/sweep-expired-peer-rpc-pending`."
  hub-dispatch/sweep-expired-peer-rpc-pending)
(def handle-command
  "Delegates to `hub-dispatch/handle-command`."
  hub-dispatch/handle-command)
(def handle-wire-p2p-hub-relay-guarded
  "Delegates to `hub-dispatch/handle-wire-p2p-hub-relay-guarded`."
  hub-dispatch/handle-wire-p2p-hub-relay-guarded)
(def handle-wire-p2p-link-bind
  "Delegates to `hub-dispatch/handle-wire-p2p-link-bind`."
  hub-dispatch/handle-wire-p2p-link-bind)
(def commit-keybox-bundle-fetch-outcome
  "Delegates to `hub-dispatch/commit-keybox-bundle-fetch-outcome`."
  hub-dispatch/commit-keybox-bundle-fetch-outcome)
(def handle-wire-payload
  "Delegates to `hub-dispatch/handle-wire-payload`."
  hub-dispatch/handle-wire-payload)
(def process-jsonl-line
  "Delegates to `hub-dispatch/process-jsonl-line`."
  hub-dispatch/process-jsonl-line)
(def route-multiplexed-envelope
  "Delegates to `hub-dispatch/route-multiplexed-envelope`."
  hub-dispatch/route-multiplexed-envelope)
(def dispatch-multiplexed-command
  "Delegates to `hub-dispatch/dispatch-multiplexed-command`."
  hub-dispatch/dispatch-multiplexed-command)
(def run-zero-burn-team-subnet-demo
  "Delegates to `hub-dispatch/run-zero-burn-team-subnet-demo`."
  hub-dispatch/run-zero-burn-team-subnet-demo)
(def run-two-domain-federation-demo
  "Delegates to `hub-dispatch/run-two-domain-federation-demo`."
  hub-dispatch/run-two-domain-federation-demo)
(def run-three-way-p2p-broadcast-demo
  "Delegates to `hub-dispatch/run-three-way-p2p-broadcast-demo`."
  hub-dispatch/run-three-way-p2p-broadcast-demo)
(def init-anchor-state
  "Delegates to `hub-dispatch/init-anchor-state`."
  hub-dispatch/init-anchor-state)
