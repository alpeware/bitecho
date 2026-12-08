(ns bitecho.core.wave-c
  "BIP-040 Wave C — Pure Sans-IO Policy-as-Pointer, Operational Params, and Root Multisig Cutover."
  (:require [bitecho.core.data :as data]
            [bitecho.fressian :as fressian]))

(def founding-devnet-root-quorum nil)
(def default-devnet-operational-params nil)

(defn evaluate-policy-boot [_opts] {:ok? false :error :not-implemented})
(defn apply-policy-update [floor-state _ptr] [floor-state [{:effect :diagnose :reason :not-implemented}]])
(defn validate-operational-params [_m] {:ok? false :error :not-implemented})
(defn init-cutover-state [_opts] {:phase :pending-provenance :generation 1})
(defn transition-cutover [state _event] [state [{:effect :diagnose :reason :not-implemented}]])
(defn build-quorum-signing-bytes [_subnet _path _seq-num _target-cid]
  (let [_ data/verify-dac _ fressian/canonical-signing-bytes] (byte-array 0)))
