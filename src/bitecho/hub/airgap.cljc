(ns bitecho.hub.airgap
  "BIP-059-S6-5f: Pure Sans-IO Air-Gap Transport & Subnet-Anchor Hub (`.cljc`).
   - 0 atoms, 0 I/O, 0 wall-clock calls, 0 unseeded rand, 0 `bitecho.rpc.*` / `bitecho.shell.*` / SCI.
   - Collapses all inline diagnostic map mutations into `common/bump-diag` (`DIAG_UPDATE_IN` ratchet).
   - Mounts into `bitecho.kernel` at `[:durable :hub/airgap]` via `bitecho.fx/mount` matching the
     locked S6 template (`H1` untrusted ingress guard, recursive secret scrubbing covering all
     widened keys, subtracted `diag-delta-effects`, and `:extra` key pass-through)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.subnet :as core-subnet]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.governance.core :as gov]
            [bitecho.hub.common :as common]
            [clojure.string :as str]))

(defn verify-and-strip-chunk-prefixes
  "Verifies per-chunk 8-char SHA-256 checksums if declared, returning:
   {:ok? true :hex <concatenated-hex>} on success, or
   {:ok? false :error \"chunk-checksum-mismatch\" :line line :expected expected :actual actual}
   on checksum failure."
  [text]
  (if-not (string? text)
    {:ok? true :hex ""}
    (let [lines (remove str/blank? (map str/trim (str/split-lines text)))]
      (if (empty? lines)
        {:ok? true :hex ""}
        (loop [remaining lines
               acc []]
          (if (empty? remaining)
            {:ok? true :hex (apply str acc)}
            (let [line (first remaining)
                  m-chunk (or (re-matches #"(?i)^L\d+(?:\s*\[\d+c\s+sha=([0-9a-f]{8})\])?:\s*(.*)$" line)
                              (re-matches #"(?i)^\[([0-9a-f]{8})\]\s*(.*)$" line))]
              (if-not m-chunk
                ;; Line without chunk headers - plain hex line
                (recur (rest remaining) (conj acc (str/replace line #"\s+" "")))
                (let [expected-sha (second m-chunk)
                      payload (str/trim (nth m-chunk 2))]
                  (if (str/blank? expected-sha)
                    ;; Header without sha (e.g. "L01: ...")
                    (recur (rest remaining) (conj acc (str/replace payload #"\s+" "")))
                    (let [actual-sha (subs (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes payload))) 0 8)]
                      (if (not= (str/lower-case expected-sha) (str/lower-case actual-sha))
                        {:ok? false
                         :error "chunk-checksum-mismatch"
                         :line line
                         :expected (str/lower-case expected-sha)
                         :actual (str/lower-case actual-sha)}
                        (recur (rest remaining) (conj acc (str/replace payload #"\s+" "")))))))))))))))

(defn strip-chunk-prefixes
  "Strips chunked line headers (e.g. 'L01 [200c sha=89abcdef]: ...' or 'L01: ...') from text.
   Verifies 8-char SHA-256 checksums if declared; returns cleaned hex if valid, or throws ex-info on mismatch."
  [text]
  (let [res (verify-and-strip-chunk-prefixes text)]
    (if (:ok? res)
      (:hex res)
      (throw (ex-info "chunk-checksum-mismatch" res)))))

(defn parse-poll-payloads
  "Parses a poll response JSON, chunked lines, or hex string into a seq of maps:
   [{:hex <envelope-hex> :relay-seq <seq> :broadcast-seq <bseq>}]."
  [raw]
  (cond
    (map? raw)
    (let [msgs (or (get raw "messages") (:messages raw) [])
          bcasts (or (get raw "broadcasts") (:broadcasts raw) [])
          snap (or (get raw "chain_state_snapshot") (get raw "chain-state-snapshot")
                   (get raw :chain-state-snapshot) (get raw :chain_state_snapshot)
                   (when (or (get raw "validator_pubkey") (get raw :validator-pubkey)) raw))
          extract-hex (fn [entry]
                        (let [raw-h (or (get entry "envelope_hex") (get entry "envelope")
                                        (:envelope-hex entry) (:envelope entry) "")
                              v-res (verify-and-strip-chunk-prefixes raw-h)]
                          (if-not (:ok? v-res)
                            v-res
                            (:hex v-res))))
          snap-hex (when (map? snap)
                     (let [raw-h (or (get snap "envelope_hex") (get snap "envelope")
                                     (:envelope-hex snap) (:envelope snap))]
                       (if (and raw-h (string? raw-h))
                         (extract-hex snap)
                         (basalt/bytes->hex (fressian/encode-wire snap)))))
          snap-err (when (and (map? snap-hex) (false? (:ok? snap-hex))) snap-hex)
          msg-items (mapv (fn [m]
                            (let [h (extract-hex m)]
                              {:hex h
                               :relay-seq (long (or (get m "relay_seq") (get m "relay-seq") (:relay-seq m) 0))
                               :broadcast-seq 0}))
                          msgs)
          msg-err (some (fn [m] (when (and (map? (:hex m)) (false? (:ok? (:hex m)))) (:hex m))) msg-items)
          bcast-items (mapv (fn [b]
                              (let [h (extract-hex b)]
                                {:hex h
                                 :relay-seq 0
                                 :broadcast-seq (long (or (get b "broadcast_seq") (get b "broadcast-seq") (:broadcast-seq b) 0))}))
                            bcasts)
          bcast-err (some (fn [b] (when (and (map? (:hex b)) (false? (:ok? (:hex b)))) (:hex b))) bcast-items)]
      (cond
        snap-err snap-err
        msg-err msg-err
        bcast-err bcast-err
        :else
        (cond-> (into [] (concat msg-items bcast-items))
          (and snap-hex (string? snap-hex))
          (conj {:hex snap-hex :relay-seq 0 :broadcast-seq 0}))))

    (string? raw)
    (let [trimmed (str/trim raw)]
      (if (or (str/starts-with? trimmed "{") (str/starts-with? trimmed "["))
        (let [parsed (try (common/parse-json-str trimmed) (catch #?(:clj Exception :cljs :default) _ nil))]
          (if (map? parsed)
            (parse-poll-payloads parsed)
            []))
        ;; Not JSON: chunked lines or raw hex
        (let [v-res (verify-and-strip-chunk-prefixes trimmed)]
          (if-not (:ok? v-res)
            v-res
            (if (seq (:hex v-res))
              [{:hex (:hex v-res) :relay-seq 0 :broadcast-seq 0}]
              [])))))

    :else []))

(defn build-ack-request-map
  "Builds an authenticated Proof-of-Possession ack request map signed by privkey-bytes."
  [pubkey-hex ^bytes privkey-bytes ack-seq ack-bseq now-ms]
  (let [pk (common/normalize-pubkey-hex pubkey-hex)
        seq-num (long (or ack-seq 0))
        ts (long (or now-ms 0))
        nonce (str "ack-" seq-num "-" (subs pk 0 (min 8 (count pk))) "-" ts)
        signing-str (str "bitecho-relay-poll-v1|" pk "|" seq-num "|" ts "|" nonce)
        sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes signing-str))
        sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))]
    (cond-> {"pubkey" pk
             "ack_seq" seq-num
             "timestamp_ms" ts
             "nonce" nonce
             "signature" sig-hex}
      (pos? (long (or ack-bseq 0))) (assoc "ack_broadcast_seq" (long ack-bseq)))))

(defn exec-import-poll
  "Pure reducer for import-poll. Ingests raw poll JSON, chunked lines, or hex envelopes.
   Passes each envelope through handle-wire-payload, updates :last-relay-seq and :last-broadcast-seq,
   and generates a signed ack_request."
  ([state cmd-map privkey-bytes]
   (exec-import-poll state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [wire-fn (:handle-wire-payload opts)
         raw-data (or (get cmd-map "file_content") (get cmd-map "file-content")
                      (get cmd-map "json") (:json cmd-map)
                      (get cmd-map "text") (:text cmd-map)
                      (get cmd-map "payload") (:payload cmd-map))
         payloads (parse-poll-payloads raw-data)]
     (cond
       (and (map? payloads) (false? (:ok? payloads)))
       {:state (common/bump-diag state :chunk-checksum-mismatch)
        :response {"ok" false "error" (:error payloads) "expected" (:expected payloads) "actual" (:actual payloads) "line" (:line payloads)}
        :net-envelopes []
        :stdout-events [{"event" "chunk-checksum-mismatch" "error" (:error payloads) "expected" (:expected payloads) "actual" (:actual payloads)}]}

       (empty? payloads)
       {:state state
        :response {"ok" false "error" "empty-or-invalid-poll-data"}
        :net-envelopes []
        :stdout-events []}

       :else
       (let [init-res {:state state :stdout-events [] :net-envelopes []
                       :p2p-dials []
                       :max-relay-seq (long (or (:last-relay-seq state) 0))
                       :max-bseq (long (or (:last-broadcast-seq state) 0))
                       :count 0}
             reduced (reduce (fn [acc item]
                               (let [h (:hex item)
                                     bs (try (basalt/hex->bytes h) (catch #?(:clj Exception :cljs :default) _ nil))]
                                 (if-not bs
                                   acc
                                   (let [w-res (if (fn? wire-fn) (wire-fn (:state acc) bs privkey-bytes) {:state (:state acc) :stdout-events [] :net-envelopes []})]
                                     (cond-> (-> acc
                                                 (assoc :state (:state w-res))
                                                 (update :stdout-events into (:stdout-events w-res))
                                                 (update :net-envelopes into (:net-envelopes w-res))
                                                 (update :max-relay-seq max (:relay-seq item))
                                                 (update :max-bseq max (:broadcast-seq item))
                                                 (update :count inc))
                                       (:p2p-dial w-res)
                                       (update :p2p-dials conj (:p2p-dial w-res)))))))
                             init-res
                             payloads)
             max-relay-seq (:max-relay-seq reduced)
             ack-skipped? (and (pos? max-relay-seq) (nil? privkey-bytes))
             new-st (cond-> (assoc (:state reduced)
                                   :last-relay-seq max-relay-seq
                                   :last-broadcast-seq (:max-bseq reduced))
                      ack-skipped?
                      (common/bump-diag :keystore-locked-ack-skipped))
             ack-req (when (and (pos? max-relay-seq) (some? privkey-bytes))
                       (build-ack-request-map (:pubkey state) privkey-bytes
                                              max-relay-seq
                                              (:max-bseq reduced)
                                              nil))]
         (cond-> {:state new-st
                  :response (cond-> {"ok" true
                                     "imported_count" (:count reduced)
                                     "last_relay_seq" max-relay-seq
                                     "last_broadcast_seq" (:max-bseq reduced)
                                     "events" (:stdout-events reduced)}
                              ack-req (assoc "ack_request" ack-req))
                  :net-envelopes (:net-envelopes reduced)
                  :stdout-events (:stdout-events reduced)}
           ack-skipped?
           (assoc :effects [{:type :diagnose
                             :effect :diagnose
                             :reason :keystore-locked-ack-skipped
                             :max-relay-seq max-relay-seq}])
           (seq (:p2p-dials reduced))
           (assoc :p2p-dial (last (:p2p-dials reduced))
                  :p2p-dials (:p2p-dials reduced))))))))

(defn exec-import
  "Pure reducer for import. Ingests a hex envelope string (or chunked lines),
   passes it through handle-wire-payload, and returns resulting state and events."
  ([state cmd-map privkey-bytes]
   (exec-import state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [wire-fn (:handle-wire-payload opts)
         raw-hex (or (get cmd-map "hex") (:hex cmd-map)
                     (get cmd-map "file_content") (get cmd-map "file-content")
                     (get cmd-map "text") (:text cmd-map))
         v-res (verify-and-strip-chunk-prefixes raw-hex)]
     (if-not (:ok? v-res)
       {:state (common/bump-diag state :chunk-checksum-mismatch)
        :response {"ok" false "error" (:error v-res) "expected" (:expected v-res) "actual" (:actual v-res) "line" (:line v-res)}
        :net-envelopes []
        :stdout-events [{"event" "chunk-checksum-mismatch" "error" (:error v-res) "expected" (:expected v-res) "actual" (:actual v-res)}]}
       (let [clean-hex (:hex v-res)
             bs (try (basalt/hex->bytes clean-hex) (catch #?(:clj Exception :cljs :default) _ nil))]
         (if (or (nil? bs) (zero? (fressian/count-bytes bs)))
           {:state state
            :response {"ok" false "error" "invalid-hex-envelope"}
            :net-envelopes []
            :stdout-events []}
           (let [w-res (if (fn? wire-fn) (wire-fn state bs privkey-bytes) {:state state :stdout-events [] :net-envelopes []})
                 events (:stdout-events w-res)]
             (cond-> {:state (:state w-res)
                      :response {"ok" true
                                 "envelope_processed" true
                                 "events" events}
                      :net-envelopes (:net-envelopes w-res)
                      :stdout-events events}
               (:p2p-dial w-res)
               (assoc :p2p-dial (:p2p-dial w-res)
                      :p2p-dials [(:p2p-dial w-res)])))))))))

(defn exec-export-poll
  "Pure helper for export-poll. Generates a signed Proof-of-Possession poll request map."
  ([state cmd-map privkey-bytes]
   (exec-export-poll state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [subs-fn (:effective-subscribed-subnets opts)
         pk (common/normalize-pubkey-hex (:pubkey state))
         since-seq (long (or (get cmd-map "since_seq") (get cmd-map "since-seq")
                             (:since_seq cmd-map) (:since-seq cmd-map)
                             (:last-relay-seq state) 0))
         since-bseq (long (or (get cmd-map "since_broadcast_seq") (get cmd-map "since-broadcast-seq")
                              (:since_broadcast_seq cmd-map) (:since-broadcast-seq cmd-map)
                              (:last-broadcast-seq state) 0))
         ts (long (or (get cmd-map "now_ms") (:now-ms cmd-map)
                      (get cmd-map "timestamp_ms") (get cmd-map "timestamp-ms")
                      (:epoch state 0)))
         nonce (str "poll-" since-seq "-" (subs pk 0 (min 8 (count pk))) "-" ts)
         signing-str (str "bitecho-relay-poll-v1|" pk "|" since-seq "|" ts "|" nonce)
         sig-bytes (crypto/sign privkey-bytes (fressian/utf8->bytes signing-str))
         sig-hex (if (string? sig-bytes) sig-bytes (basalt/bytes->hex sig-bytes))
         eff-subnets (vec (sort (if (fn? subs-fn) (subs-fn state) (or (:subscribed-subnets state) #{}))))
         req {"pubkey" pk
              "since_seq" since-seq
              "since_broadcast_seq" since-bseq
              "subnets" eff-subnets
              "subnet_ids" eff-subnets
              "timestamp_ms" ts
              "nonce" nonce
              "signature" sig-hex}]
     {:state state
      :response {"ok" true
                 "poll_request" req}
      :net-envelopes []
      :stdout-events []})))

(defn exec-ack
  "Pure helper for ack. If session target is provided, emits a session-ack envelope for that session.
   Otherwise emits a relay ack_request."
  ([state cmd-map privkey-bytes]
   (exec-ack state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [resolve-fn (:resolve-session-id opts)
         ack-env-fn (:build-session-ack-envelope opts)
         target (or (get cmd-map "session_id") (get cmd-map "session-id") (get cmd-map "session")
                    (:session_id cmd-map) (:session-id cmd-map) (:session cmd-map)
                    (get cmd-map "to") (:to cmd-map)
                    (get cmd-map "peer") (:peer cmd-map)
                    (get cmd-map "callee") (:callee cmd-map))]
     (if target
       (let [resolved-sid (when (fn? resolve-fn) (resolve-fn state cmd-map :open))]
         (cond
           (and (map? resolved-sid) (false? (:ok? resolved-sid)))
           {:state state
            :response {"ok" false "error" (:error resolved-sid) "matches" (:matches resolved-sid)}
            :net-envelopes []
            :stdout-events []}

           (nil? resolved-sid)
           {:state state
            :response {"ok" false "error" "session-not-open"}
            :net-envelopes []
            :stdout-events []}

           :else
           (let [sid resolved-sid
                 session (get-in state [:sessions sid])]
             (if-not (and session (= "open" (:state session)))
               {:state state
                :response {"ok" false "error" "session-not-open"}
                :net-envelopes []
                :stdout-events []}
               (let [contig (long (or (:contiguous-rx-seq session) 0))
                     msg-seq (long (or (get cmd-map "seq") (:seq cmd-map) contig))
                     seen-seqs (vec (sort (or (:seen (:replay-window session)) [])))
                     env (when (fn? ack-env-fn) (ack-env-fn state sid (:peer session) contig msg-seq seen-seqs privkey-bytes))]
                 {:state state
                  :response {"ok" true "session_id" sid "ack_seq" contig "acked_seq" msg-seq}
                  :net-envelopes (if env [env] [])
                  :stdout-events []})))))
       (let [up-to-seq (long (or (get cmd-map "up_to_seq") (get cmd-map "up-to-seq")
                                 (get cmd-map "seq") (:seq cmd-map)
                                 (:up_to_seq cmd-map) (:up-to-seq cmd-map) 0))
             up-to-bseq (when-let [b (or (get cmd-map "up_to_broadcast_seq") (get cmd-map "up-to-broadcast-seq")
                                         (:up_to_broadcast_seq cmd-map) (:up-to-broadcast-seq cmd-map))]
                          (long b))
             now-ms (long (or (get cmd-map "now_ms") (:now-ms cmd-map)
                              (get cmd-map "timestamp_ms") (get cmd-map "timestamp-ms")
                              (:epoch state 0)))
             ack-req (build-ack-request-map (:pubkey state) privkey-bytes up-to-seq up-to-bseq now-ms)]
         {:state state
          :response {"ok" true
                     "ack_request" ack-req}
          :net-envelopes []
          :stdout-events []})))))

(defn exec-export-ack
  "Pure helper for export-ack. If session target is provided, emits a session-ack envelope and returns envelope_hex.
   Otherwise emits a signed Proof-of-Possession ack request map."
  ([state cmd-map privkey-bytes]
   (exec-export-ack state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [target (or (get cmd-map "session_id") (get cmd-map "session-id") (get cmd-map "session")
                    (:session_id cmd-map) (:session-id cmd-map) (:session cmd-map)
                    (get cmd-map "to") (:to cmd-map)
                    (get cmd-map "peer") (:peer cmd-map)
                    (get cmd-map "callee") (:callee cmd-map))]
     (if target
       (let [res (exec-ack state cmd-map privkey-bytes opts)]
         (if-not (get-in res [:response "ok"])
           res
           (let [env (first (:net-envelopes res))
                 env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
             {:state (:state res)
              :response (cond-> (:response res)
                          env-hex (assoc "envelope_hex" env-hex))
              :net-envelopes (:net-envelopes res)
              :stdout-events (:stdout-events res)})))
       (exec-ack state cmd-map privkey-bytes opts)))))

(defn exec-export-offer
  "Pure helper for export-offer. Emits a channel offer and returns its envelope hex."
  ([state cmd-map privkey-bytes]
   (exec-export-offer state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [offer-fn (:exec-offer opts)
         callee (or (get cmd-map "to") (get cmd-map "callee") (get cmd-map "peer")
                    (get cmd-map "session_id") (get cmd-map "session-id")
                    (:to cmd-map) (:callee cmd-map) (:peer cmd-map)
                    (:session_id cmd-map) (:session-id cmd-map))
         off-map (assoc cmd-map "callee" callee)
         res (if (fn? offer-fn) (offer-fn state off-map privkey-bytes) {:state state :response {"ok" false "error" "missing-offer-fn"} :net-envelopes [] :stdout-events []})]
     (if-not (get-in res [:response "ok"])
       res
       (let [env (last (:net-envelopes res))
             env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
         {:state (:state res)
          :response (cond-> (:response res)
                      env-hex (assoc "envelope_hex" env-hex))
          :net-envelopes (:net-envelopes res)
          :stdout-events (:stdout-events res)})))))

(defn exec-export-send
  "Pure helper for export-send. Emits a sealed message and returns its envelope hex."
  ([state cmd-map privkey-bytes]
   (exec-export-send state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [send-fn (:exec-send opts)
         res (if (fn? send-fn) (send-fn state cmd-map privkey-bytes) {:state state :response {"ok" false "error" "missing-send-fn"} :net-envelopes [] :stdout-events []})]
     (if-not (get-in res [:response "ok"])
       res
       (let [env (first (:net-envelopes res))
             env-hex (basalt/bytes->hex (fressian/encode-canonical env))]
         {:state (:state res)
          :response (assoc (:response res) "envelope_hex" env-hex)
          :net-envelopes (:net-envelopes res)
          :stdout-events (:stdout-events res)})))))

(defn exec-export-reveal
  "Pure helper for export-reveal. Emits rendezvous reveal / ack vouchers and returns envelope_hex."
  ([state cmd-map privkey-bytes]
   (exec-export-reveal state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [rv-fn (:exec-rendezvous-accept opts)
         res (if (fn? rv-fn) (rv-fn state cmd-map privkey-bytes) {:state state :response {"ok" false "error" "missing-rendezvous-accept-fn"} :net-envelopes [] :stdout-events []})]
     (if-not (get-in res [:response "ok"])
       res
       (let [envs (:net-envelopes res)
             env (first envs)
             env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))
             hexes (mapv #(basalt/bytes->hex (fressian/encode-canonical %)) envs)]
         {:state (:state res)
          :response (cond-> (:response res)
                      env-hex (assoc "envelope_hex" env-hex)
                      (seq hexes) (assoc "envelopes_hex" hexes))
          :net-envelopes envs
          :stdout-events (:stdout-events res)})))))

(defn exec-export-p2p-offer
  "Pure helper for export-p2p-offer. Emits a p2p-offer envelope and returns envelope_hex."
  ([state cmd-map privkey-bytes]
   (exec-export-p2p-offer state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [p2p-fn (:exec-p2p-offer opts)
         res (if (fn? p2p-fn) (p2p-fn state cmd-map privkey-bytes) {:state state :response {"ok" false "error" "missing-p2p-offer-fn"} :net-envelopes [] :stdout-events []})]
     (if-not (get-in res [:response "ok"])
       res
       (let [env (last (:net-envelopes res))
             env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
         {:state (:state res)
          :response (cond-> (:response res)
                      env-hex (assoc "envelope_hex" env-hex))
          :net-envelopes (:net-envelopes res)
          :stdout-events (:stdout-events res)})))))

(defn exec-export-p2p-answer
  "Pure helper for export-p2p-answer. Emits a p2p-answer envelope and returns envelope_hex."
  ([state cmd-map privkey-bytes]
   (exec-export-p2p-answer state cmd-map privkey-bytes nil))
  ([state cmd-map privkey-bytes opts]
   (let [p2p-fn (:exec-p2p-answer opts)
         res (if (fn? p2p-fn) (p2p-fn state cmd-map privkey-bytes) {:state state :response {"ok" false "error" "missing-p2p-answer-fn"} :net-envelopes [] :stdout-events []})]
     (if-not (get-in res [:response "ok"])
       res
       (let [env (last (:net-envelopes res))
             env-hex (when env (basalt/bytes->hex (fressian/encode-canonical env)))]
         {:state (:state res)
          :response (cond-> (:response res)
                      env-hex (assoc "envelope_hex" env-hex))
          :net-envelopes (:net-envelopes res)
          :stdout-events (:stdout-events res)})))))

(defn derive-parent-subnet-id
  "BIP-026 S4.1: Derives parent subnet ID from:
   1. explicit parent-sid,
   2. parent prefix of hierarchical sub-id (stripping final /segment),
   3. (:subnet-id state) when distinct from sub-id,
   4. fallback \"global\"."
  [state sub-id explicit-parent]
  (cond
    (and (string? explicit-parent) (not (str/blank? explicit-parent)))
    explicit-parent

    (and (string? sub-id) (str/includes? sub-id "/"))
    (let [idx (.lastIndexOf ^String sub-id "/")]
      (if (pos? idx) (subs sub-id 0 idx) (or (:subnet-id state) "global")))

    (and (string? (:subnet-id state))
         (not (str/blank? (:subnet-id state)))
         (not= (:subnet-id state) sub-id))
    (:subnet-id state)

    :else
    "global"))

(defn ensure-light-node-subnet-mux
  "Ensures local parent/child subnet mux instances exist for `sub-id`."
  ([state sub-id privkey-bytes]
   (ensure-light-node-subnet-mux state sub-id privkey-bytes nil))
  ([state sub-id privkey-bytes explicit-parent]
   (if (or (contains? (:subnets state) sub-id)
           (:bitecho.subnet/unified? state)
           (nil? privkey-bytes)
           (nil? (:pubkey state))
           (= sub-id "global"))
     state
     (let [parent-sid (derive-parent-subnet-id state sub-id explicit-parent)
           parent-policy {:subnet/id parent-sid
                          :subnet/gate {:gate/mode :permissionless :gate/admission :open :gate/trust-anchors #{(:pubkey state)}}
                          :subnet/economy {:economy/mode :burn-only :economy/burn-floor 0}
                          :subnet/path-acl [{:pattern "anchor/*" :principal {:type :allowlist :pubkeys #{(:pubkey state)}}}]
                          :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}}
           child-policy {:subnet/id sub-id
                         :subnet/parent-id parent-sid
                         :subnet/gate {:gate/mode :permissioned :gate/admission :allowlist :gate/trust-anchors #{(:pubkey state)}}
                         :subnet/economy {:economy/mode :none :economy/burn-floor 0 :economy/settlement-take-bps 0}
                         :subnet/path-acl [{:pattern "head/*" :principal {:type :allowlist :signers #{(:pubkey state)}}}]
                         :subnet/replication {:replication/pointers :gossip-crdt :replication/blobs :eager-push}
                         :subnet/anchoring {:trigger :epoch
                                            :authority-privkey privkey-bytes
                                            :authority-pubkey (:pubkey state)}}
           parent-inst (:instance (core-subnet/init-subnet-instance parent-policy))
           child-inst (:instance (core-subnet/init-subnet-instance child-policy))]
       (update state :subnets (fn [m]
                                (assoc (or m {})
                                       parent-sid (or (get m parent-sid) parent-inst)
                                       sub-id child-inst)))))))

(defn anchor-effects->net-envelopes
  "Converts `:anchor-to-parent` effects into signed gossip envelopes."
  [state privkey-bytes effects]
  (if-not privkey-bytes
    []
    (vec
     (keep (fn [eff]
             (when (= :anchor-to-parent (:effect eff))
               (let [parent-sid (str (or (:parent-subnet eff) "global"))
                     payload (common/freeze-payload (merge {:type :anchor-to-parent} eff))
                     burn-amt (max 100 (common/effective-signaling-burn-floor state))]
                 (common/build-gossip-envelope (:pubkey state) privkey-bytes payload burn-amt parent-sid))))
           effects))))

(defn store-anchor-in-parent-subnet
  "BIP-026 S2.1 (B10): Persists a newly created anchor pointer & blob into the local parent
   subnet `:data` so `verify-subnet-anchor` auto-resolves 2-tuple `[parent-sid \"anchor/<child>\"]`."
  [mux-st effects anchor-map]
  (let [eff-anchors (filter #(= :anchor-to-parent (:type %)) (or effects []))
        items (if (seq eff-anchors)
                eff-anchors
                (when (and (map? anchor-map) (:pointer anchor-map) (:blob anchor-map))
                  [{:parent-subnet (get-in anchor-map [:pointer :pointer/subnet])
                    :pointer (:pointer anchor-map)
                    :blob (:blob anchor-map)}]))]
    (reduce
     (fn [st item]
       (let [ptr (:pointer item)
             blob (:blob item)
             parent-sid (or (:parent-subnet item) (:pointer/subnet ptr))
             ptr-path (:pointer/path ptr)
             cid (:blob/cid blob)]
         (if (and parent-sid ptr-path cid
                  (contains? (:subnets st) parent-sid)
                  (not (:bitecho.subnet/unified? (get-in st [:subnets parent-sid]))))
           (-> st
               (assoc-in [:subnets parent-sid :data :pointers [parent-sid ptr-path]] ptr)
               (assoc-in [:subnets parent-sid :data :blobs :entries cid] blob))
           st)))
     mux-st
     items)))

(defn exec-anchor-subnet
  "Anchors a child subnet's Merkle root into its parent subnet."
  ([state effective-map privkey-bytes sub-id]
   (exec-anchor-subnet state effective-map privkey-bytes sub-id nil))
  ([state effective-map privkey-bytes sub-id opts]
   (let [mux-fn (:dispatch-multiplexed-command opts)
         explicit-parent (or (get effective-map "parent_subnet")
                             (get effective-map "parent-subnet")
                             (:parent-subnet effective-map))
         state (ensure-light-node-subnet-mux state sub-id privkey-bytes explicit-parent)]
     (cond
       (contains? (:subnets state) sub-id)
       (let [anc-cmd (cond-> (assoc effective-map :type :anchor-subnet)
                       (:dac state) (assoc :dac (:dac state)))
             res (if (fn? mux-fn) (mux-fn state sub-id anc-cmd privkey-bytes) {:mux state :response {"ok" false "error" "missing-multiplex-fn"} :effects [] :net-envelopes [] :stdout-events []})
             anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))
             next-mux (store-anchor-in-parent-subnet (:mux res) (:effects res) (get-in res [:response "anchor"]))]
         {:state next-mux
          :response (:response res)
          :effects (or (:effects res) [])
          :net-envelopes (into (vec (or (:net-envelopes res) [])) anchor-envs)
          :stdout-events (or (:stdout-events res) [])})

       (:bitecho.subnet/unified? state)
       (let [anc-cmd (cond-> (assoc effective-map :type :anchor-subnet)
                       (:dac state) (assoc :dac (:dac state)))
             res (core-subnet/reduce-subnet state anc-cmd)
             anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))]
         {:state (:state res)
          :response (if (:applied? res)
                      (cond-> {"ok" true "subnet" (:subnet/id (:policy state))}
                        (:anchor res) (assoc "anchor" (:anchor res)))
                      {"ok" false "error" (str (:error res))})
          :effects (or (:effects res) [])
          :net-envelopes anchor-envs
          :stdout-events []})

       :else
       {:state state :response {"ok" false "error" "subnet-not-found" "subnet" sub-id} :net-envelopes [] :stdout-events []}))))

(defn exec-epoch-tick
  "Advances epoch governance upgrades and optional subnet anchoring ticks."
  ([state effective-map privkey-bytes sub-id]
   (exec-epoch-tick state effective-map privkey-bytes sub-id nil))
  ([state effective-map privkey-bytes sub-id opts]
   (let [mux-fn (:dispatch-multiplexed-command opts)
         explicit-ep (common/parse-long-safe (or (get effective-map "epoch") (:epoch effective-map)) nil)
         target-ep (long (or explicit-ep (inc (long (or (:epoch state) 0)))))
         act-res (gov/activate-epoch-upgrades (or (:governance state) (gov/init-governance-state)) target-ep)
         gov-st (dissoc (or (:state act-res) act-res) :state :activated)
         state (-> state
                   (assoc :governance gov-st)
                   (cond-> explicit-ep (assoc :epoch target-ep))
                   (ensure-light-node-subnet-mux sub-id privkey-bytes))]
     (cond
       (contains? (:subnets state) sub-id)
       (let [res (if (fn? mux-fn) (mux-fn state sub-id (assoc effective-map :type :epoch-tick) privkey-bytes) {:mux state :response {"ok" true "epoch" target-ep "unchanged" true} :effects [] :net-envelopes [] :stdout-events []})
             anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))
             mux-st (assoc (:mux res) :governance gov-st)]
         {:state (if explicit-ep (assoc mux-st :epoch target-ep) mux-st)
          :response (:response res)
          :effects (or (:effects res) [])
          :net-envelopes (into (vec (or (:net-envelopes res) [])) anchor-envs)
          :stdout-events (or (:stdout-events res) [])})

       (:bitecho.subnet/unified? state)
       (let [res (core-subnet/reduce-subnet state (assoc effective-map :type :epoch-tick))
             anchor-envs (anchor-effects->net-envelopes state privkey-bytes (:effects res))]
         {:state (assoc (:state res) :governance gov-st)
          :response (if (:applied? res)
                      (cond-> {"ok" true "subnet" (:subnet/id (:policy state))}
                        (:anchor res) (assoc "anchor" (:anchor res)))
                      {"ok" true "subnet" (:subnet/id (:policy state)) "unchanged" true})
          :effects (or (:effects res) [])
          :net-envelopes anchor-envs
          :stdout-events []})

       :else
       {:state (assoc state :epoch target-ep :governance gov-st)
        :response {"ok" true "epoch" target-ep}
        :net-envelopes []
        :stdout-events []}))))

(defn exec-verify-subnet-anchor
  "Verifies a child subnet anchor pointer and blob against parent subnet context."
  [state effective-map sub-id]
  (let [child-sid (or (get effective-map "subnet_id")
                      (get effective-map "subnet-id")
                      (:subnet-id effective-map)
                      sub-id)
        explicit-parent (or (get effective-map "parent_subnet")
                            (get effective-map "parent-subnet")
                            (:parent-subnet effective-map))
        parent-sid (derive-parent-subnet-id state child-sid explicit-parent)
        parent-inst (when (:subnets state) (get-in state [:subnets parent-sid]))
        anchor-path (when child-sid (str "anchor/" child-sid))
        ptr-key (when anchor-path [parent-sid anchor-path])
        explicit-ptr (or (:pointer effective-map) (get effective-map "pointer"))
        explicit-blob (or (:blob effective-map) (get effective-map "blob"))
        ;; BIP-026 S2.1 (B10): Auto-resolve stored 2-tuple [parent-sid "anchor/<child>"] pointer & blob
        ptr (or explicit-ptr
                (when (and parent-inst ptr-key)
                  (or (get-in parent-inst [:data :pointers ptr-key])
                      (get-in parent-inst [:pointers ptr-key])))
                (when ptr-key
                  (get-in state [:artifact-pointers ptr-key])))
        target-cid (when (map? ptr) (:pointer/target ptr))
        blob (or explicit-blob
                 (when (and parent-inst target-cid)
                   (or (get-in parent-inst [:data :blobs :entries target-cid])
                       (get-in parent-inst [:blobs target-cid])))
                 (when target-cid
                   (get-in state [:artifact-blobs target-cid])))
        prev-anchor (or (:prev-anchor effective-map) (:prev-anchor-entry effective-map) (get effective-map "prev_anchor"))
        now-ms (long (or (:now-ms effective-map) 0))
        parent-ctx (cond
                     (and parent-inst (:bitecho.subnet/unified? parent-inst))
                     (core-subnet/pointer-verify-ctx parent-inst nil now-ms)

                     (:bitecho.subnet/unified? state)
                     (core-subnet/pointer-verify-ctx state nil now-ms)

                     :else
                     (or (:parent-ctx effective-map) (get effective-map "parent_ctx")
                         (when (and (map? ptr) (:pointer/authority ptr))
                           {:path-acl [{:pattern "anchor/*"
                                        :principal {:type :pubkey :pubkey (:pointer/authority ptr)}}]})
                         {}))]
    (if (and (nil? explicit-ptr) (nil? ptr))
      {:state state
       :response {"ok" false
                  "error" "anchor-not-found"
                  "child_subnet" child-sid
                  "parent_subnet" parent-sid}
       :net-envelopes []
       :stdout-events []}
      (let [res (core-subnet/verify-subnet-anchor ptr blob parent-ctx prev-anchor)]
        {:state state
         :response (if (:ok? res)
                     {"ok" true "verified" true "child_subnet" (:child-subnet res) "merkle_root" (:merkle-root res) "child_epoch" (:child-epoch res) "anchor_seq" (:anchor-seq res)}
                     {"ok" false "error" (str (:error res))})
         :net-envelopes []
         :stdout-events []}))))

;; =============================================================================
;; BIP-059-S6-5f: Canonical Hub Step Reducer & `fx/mount`
;; =============================================================================

(def ^:private secret-key-names
  #{:privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
    :mldsa65-privkey-bytes :mldsa65_privkey_bytes "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
    :private-key :private_key "private-key" "private_key"
    :privkey "privkey"
    :ephemeral-priv :ephemeral_priv "ephemeral-priv" "ephemeral_priv"})

(defn- strip-secret-keys
  "Recursively scrubs secret key fields from responses, effects, envelopes, and diagnostics.
   CLJS string-keyed `sorted-map`-safe."
  [x]
  (cond
    (map? x)
    (reduce-kv (fn [acc k v]
                 (if (contains? secret-key-names k)
                   acc
                   (assoc acc k (strip-secret-keys v))))
               (if (sorted? x) (empty x) {})
               x)

    (vector? x)
    (mapv strip-secret-keys x)

    (set? x)
    (into (empty x) (map strip-secret-keys) x)

    (sequential? x)
    (doall (map strip-secret-keys x))

    :else x))

(defn- diag-delta-effects
  "Emits canonical `:fx/diagnose` effects for diagnostic counters incremented between
   `prev-state` and `next-state`, subtracting already-lifted `:fx/diagnose` frequencies
   (`S6-1 r2 M1`) so failure paths never double-count."
  [prev-state next-state lifted-fx op]
  (let [d0 (or (:diagnostics prev-state) {})
        d1 (or (:diagnostics next-state) {})
        lifted-counts (frequencies (keep #(when (= :fx/diagnose (:fx/type %)) (:code %)) lifted-fx))]
    (reduce-kv
     (fn [acc k v1]
       (if (integer? v1)
         (let [v0 (long (or (get d0 k) 0))
               delta (- (long v1) v0)
               extra (- delta (long (get lifted-counts k 0)))]
           (if (pos? extra)
             (into acc (repeat extra {:fx/type :fx/diagnose
                                      :code k
                                      :op op}))
             acc))
         acc))
     []
     d1)))

(defn step-airgap-hub
  "Pure canonical hub step reducer `(step-airgap-hub slice event) -> [slice' canonical-fx]`.
   Routes `:hub.airgap/*` ops (or `:action` keywords via `:hub.airgap/exec`) onto the
   extracted air-gap/chunk/poll/ack/subnet-anchor hub functions and lifts outcomes into
   the 10-family `:fx/*` algebra (`bitecho.fx/lift-result`), recursively scrubbing secret keys."
  [slice event]
  (let [st0 (if (map? slice) slice {})
        raw-op (or (:action event) (:op event))
        op (if (and (keyword? raw-op) (nil? (namespace raw-op)))
             (keyword "hub.airgap" (name raw-op))
             raw-op)
        cmd (or (:cmd event) {})
        priv (:privkey-bytes event)
        opts (:opts event)
        sub-id (or (:subnet-id event) (:subnet-id st0))
        raw-res
        (case op
          :hub.airgap/exec-import-poll
          (exec-import-poll st0 cmd priv opts)

          :hub.airgap/exec-import
          (exec-import st0 cmd priv opts)

          :hub.airgap/exec-export-poll
          (exec-export-poll st0 cmd priv opts)

          :hub.airgap/exec-ack
          (exec-ack st0 cmd priv opts)

          :hub.airgap/exec-export-ack
          (exec-export-ack st0 cmd priv opts)

          :hub.airgap/exec-export-offer
          (exec-export-offer st0 cmd priv opts)

          :hub.airgap/exec-export-send
          (exec-export-send st0 cmd priv opts)

          :hub.airgap/exec-export-reveal
          (exec-export-reveal st0 cmd priv opts)

          :hub.airgap/exec-export-p2p-offer
          (exec-export-p2p-offer st0 cmd priv opts)

          :hub.airgap/exec-export-p2p-answer
          (exec-export-p2p-answer st0 cmd priv opts)

          :hub.airgap/exec-anchor-subnet
          (exec-anchor-subnet st0 cmd priv sub-id opts)

          :hub.airgap/exec-epoch-tick
          (exec-epoch-tick st0 cmd priv sub-id opts)

          :hub.airgap/exec-verify-subnet-anchor
          (exec-verify-subnet-anchor st0 cmd sub-id)

          {:state st0
           :effects [{:fx/type :fx/diagnose
                      :code :unknown-airgap-hub-op
                      :op op}]})
        safe-res (if (map? raw-res)
                   (-> raw-res
                       (dissoc :privkey-bytes :privkey_bytes "privkey-bytes" "privkey_bytes"
                               :mldsa65-privkey-bytes :mldsa65_privkey_bytes
                               "mldsa65-privkey-bytes" "mldsa65_privkey_bytes"
                               :private-key :private_key "private-key" "private_key"
                               :privkey "privkey" :ephemeral-priv :ephemeral_priv
                               "ephemeral-priv" "ephemeral_priv")
                       (cond-> (contains? raw-res :response)
                         (update :response strip-secret-keys))
                       (cond-> (contains? raw-res :effects)
                         (update :effects strip-secret-keys))
                       (cond-> (contains? raw-res :net-envelopes)
                         (update :net-envelopes strip-secret-keys))
                       (cond-> (contains? raw-res :stdout-events)
                         (update :stdout-events strip-secret-keys)))
                   raw-res)
        [st1 lifted-fx] (fx/lift-result st0 safe-res)
        diag-fx (diag-delta-effects st0 st1 lifted-fx op)]
    [st1 (mapv strip-secret-keys (into lifted-fx diag-fx))]))

(def mount-airgap-hub
  "Mounted air-gap transport & subnet-anchor hub reducer at `[:durable :hub/airgap]` via `bitecho.fx/mount`."
  (fx/mount [:durable :hub/airgap]
            step-airgap-hub
            {:init-fn (fn [] {})}))
