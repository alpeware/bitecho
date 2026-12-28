(ns bitecho.physics.stream
  "BIP-049 §3.3: Framed Duplex Pipes (`:wire` / `:relay`), Generation Fencing (`SC-3`),
   and BIP-B `L1-G5` Length-Confidential Padded-Wire-Byte Metering (`SC-1`, `SC-5`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded randomness.
   - Reuses `bitecho.crypto.subnet-broadcast/compute-bucket-size` so byte-metered charges
     compute strictly over BIP-B padded outer wire lengths, never unpadded plaintext length."
  (:require [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.fressian :as fressian]
            [bitecho.schema :as schema]))

(def aead-frame-overhead-bytes
  "Fixed outer AEAD tag + frame header overhead added to padded BIP-B buckets (16 B tag + 24 B nonce/hdr)."
  40)

(def valid-transports
  "Permitted transport kinds for framed duplex physics streams."
  #{:wire :relay})

(defn padded-wire-metrics
  "Computes BIP-B `L1-G5` length-confidential padded bucket & outer wire byte counts
   for `plaintext-bytes` (never exposing unpadded plaintext length to metering).
   Returns `{:ok? true :padded-bucket-bytes <int> :padded-wire-bytes <int>}`
   or `{:ok? false :error :stream-frame-too-large}`."
  [plaintext-bytes]
  (if-not (schema/byte-buffer-like? plaintext-bytes)
    {:ok? false :error :invalid-stream-payload}
    (let [raw-len (fressian/count-bytes plaintext-bytes)
          framed-len (+ 4 raw-len)
          bucket (sb/compute-bucket-size framed-len)]
      (if (> bucket sb/max-padded-plaintext-bytes)
        {:ok? false :error :stream-frame-too-large}
        {:ok? true
         :padded-bucket-bytes bucket
         :padded-wire-bytes (+ bucket aead-frame-overhead-bytes)}))))

(defn init-stream-state
  "Initializes pure generation-tagged stream registry (`[:streams [genesis-cid stream-id]]`)."
  []
  {:streams {}
   :diagnostics {:dropped 0
                 :stale-generation-ignored 0
                 :stream-frame-too-large 0
                 :stream-not-open 0}})

(defn transition-stream
  "Pure generation-fenced stream reducer (`SC-3`, Rules 4 & 5):
   `(transition-stream state event) -> {:ok? bool :state new-state :effects [...] ...}`
   Events:
   - `{:type :open :genesis-cid <cid64> :stream-id <str> :transport (:wire | :relay)}`
   - `{:type :send | :recv :genesis-cid <cid64> :stream-id <str> :generation <int> :plaintext-bytes <bytes>}`
   - `{:type :close :genesis-cid <cid64> :stream-id <str> :generation <int>}`"
  [state {:keys [type genesis-cid stream-id transport generation plaintext-bytes]}]
  (let [k [genesis-cid stream-id]
        cur (get-in state [:streams k])]
    (case type
      :open
      (cond
        (not (and (schema/valid-cid64? genesis-cid)
                  (schema/non-blank-string? stream-id)
                  (contains? valid-transports transport)))
        {:ok? false
         :error :invalid-stream-open
         :state state
         :effects [{:fx/type :fx/diagnose :reason :invalid-stream-open}]}

        :else
        (let [next-gen (inc (long (or (:generation cur) 0)))
              st' (assoc-in state [:streams k]
                            {:phase :open
                             :generation next-gen
                             :transport transport
                             :metered-wire-bytes (long (or (:metered-wire-bytes cur) 0))})]
          {:ok? true
           :generation next-gen
           :state st'
           :effects [{:fx/type :fx/stream :op :open :genesis-cid genesis-cid :stream-id stream-id
                      :transport transport :generation next-gen}]}))

      (:send :recv)
      (let [cur-gen (long (or (:generation cur) 0))
            ev-gen (long (or generation 0))]
        (cond
          (or (nil? cur) (not= :open (:phase cur)))
          (let [st' (-> state
                        (update-in [:diagnostics :dropped] (fnil inc 0))
                        (update-in [:diagnostics :stream-not-open] (fnil inc 0)))]
            {:ok? false
             :error :stream-not-open
             :padded-wire-bytes 0
             :state st'
             :effects [{:fx/type :fx/diagnose :reason :stream-not-open :stream-id stream-id}]})

          (or (not (integer? generation)) (not= ev-gen cur-gen))
          (let [st' (-> state
                        (update-in [:diagnostics :dropped] (fnil inc 0))
                        (update-in [:diagnostics :stale-generation-ignored] (fnil inc 0)))]
            {:ok? false
             :error :stale-generation-ignored
             :padded-wire-bytes 0
             :state st'
             :effects [{:fx/type :fx/diagnose
                        :reason :stale-generation-ignored
                        :genesis-cid genesis-cid
                        :stream-id stream-id
                        :event-generation generation
                        :current-generation cur-gen}]})

          :else
          (let [m (padded-wire-metrics plaintext-bytes)]
            (if-not (:ok? m)
              (let [err (:error m)
                    st' (-> state
                            (update-in [:diagnostics :dropped] (fnil inc 0))
                            (update-in [:diagnostics err] (fnil inc 0)))]
                {:ok? false
                 :error err
                 :padded-wire-bytes 0
                 :state st'
                 :effects [{:fx/type :fx/diagnose :reason err :stream-id stream-id}]})
              (let [pw (:padded-wire-bytes m)
                    st' (update-in state [:streams k :metered-wire-bytes] (fnil + 0) pw)]
                {:ok? true
                 :generation cur-gen
                 :transport (:transport cur)
                 :padded-bucket-bytes (:padded-bucket-bytes m)
                 :padded-wire-bytes pw
                 :state st'
                 :effects [{:fx/type :fx/stream
                            :op type
                            :genesis-cid genesis-cid
                            :stream-id stream-id
                            :transport (:transport cur)
                            :generation cur-gen
                            :padded-wire-bytes pw}]})))))

      :close
      (let [cur-gen (long (or (:generation cur) 0))
            ev-gen (long (or generation 0))]
        (cond
          (nil? cur)
          {:ok? false
           :error :stream-not-open
           :state state
           :effects [{:fx/type :fx/diagnose :reason :stream-not-open :stream-id stream-id}]}

          (or (not (integer? generation)) (not= ev-gen cur-gen))
          (let [st' (-> state
                        (update-in [:diagnostics :dropped] (fnil inc 0))
                        (update-in [:diagnostics :stale-generation-ignored] (fnil inc 0)))]
            {:ok? false
             :error :stale-generation-ignored
             :state st'
             :effects [{:fx/type :fx/diagnose
                        :reason :stale-generation-ignored
                        :genesis-cid genesis-cid
                        :stream-id stream-id
                        :event-generation generation
                        :current-generation cur-gen}]})

          :else
          (let [st' (assoc-in state [:streams k :phase] :closed)]
            {:ok? true
             :generation cur-gen
             :state st'
             :effects [{:fx/type :fx/stream :op :close :genesis-cid genesis-cid :stream-id stream-id
                        :generation cur-gen}]})))

      {:ok? false
       :error :unknown-stream-event
       :state state
       :effects [{:fx/type :fx/diagnose :reason :unknown-stream-event :type type}]})))
