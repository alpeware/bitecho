(ns bitecho.shell
  "BIP-048 Wave 2: Domain-agnostic `IShell` protocol and the 6 canonical `:fx/*`
   effect families (`SC-1`).
   - 0 atoms, 0 I/O, 0 wall-clock, 0 unseeded rand.")

(def canonical-effect-families
  "The 6 canonical `:fx/*` effect families permitted across `IShell` boundaries."
  #{:fx/stream
    :fx/cas
    :fx/persist
    :fx/crypto
    :fx/timer
    :fx/telemetry})

(defn valid-effect?
  "Returns true iff `effect` is a map whose `:fx/type` belongs to `canonical-effect-families`."
  [effect]
  (boolean (and (map? effect)
                (contains? canonical-effect-families (:fx/type effect)))))

(defn partition-effects
  "Partitions a sequence of effect maps into `{:valid [...] :invalid [...]}`."
  [effects]
  (reduce
   (fn [acc fx]
     (if (valid-effect? fx)
       (update acc :valid conj fx)
       (update acc :invalid conj fx)))
   {:valid [] :invalid []}
   (or effects [])))

(defprotocol IShell
  (exec-effects! [shell effects enqueue-events!]
    "Executes declarative effect maps from the 6 canonical `:fx/*` families and
     reports async completions/failures strictly as typed Event maps via
     `(enqueue-events! [event ...])`."))
