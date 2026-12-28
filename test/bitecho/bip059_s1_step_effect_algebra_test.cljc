(ns bitecho.bip059-s1-step-effect-algebra-test
  "BIP-059 Phase A Wave S1 Strict-TDD verification suite (Rules 1-6):
   - `bitecho.fx`: 10-family `:fx/*` algebra, idempotent `normalize-effect`, return-shape
     lift adapters (`lift-commands-result`, `lift-effects-result`, `lift-light-result`, `lift-result`),
     `mount` lens combinator, diagnostic conservation through `kernel/fold-diagnostics`,
     and `IShell` bridge (`to-ishell-effects`).
   - `bitecho.util.window`: monotonic HWM + gap-window + bounded FIFO/TTL seen-set invariants.
   - `bitecho.util.bucket`: exact integer token-bucket rate limiter + concurrency-cap lease invariants.
   - CI static ratchets: zero atoms / zero wall-clock / zero direct `:diagnostics` updates in S1
     modules, and repo-wide `update-in ... :diagnostics` ceiling `<= 843` (`d0161f8` baseline)."
  (:require [bitecho.fx :as fx]
            [bitecho.kernel :as kernel]
            [bitecho.schema :as schema]
            [bitecho.shell :as shell]
            [bitecho.util.bucket :as bucket]
            [bitecho.util.window :as window]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; 1. Effect Algebra Normalization & Conservation Invariants
;; =============================================================================

(def ^:private gen-legacy-effect
  (gen/one-of
   [(gen/fmap (fn [r] {:effect :diagnose :reason r})
              (gen/elements [:bad-sig :rate-limited :stale-gen :invalid-input]))
    (gen/fmap (fn [c] {:type :diagnose :code c :severity :info})
              (gen/elements [:replayed :cache-hit :unknown-wire-keys]))
    (gen/fmap (fn [e] {:kind :audit :error e})
              (gen/elements [:acl-denied :expired-grant]))
    (gen/fmap (fn [p] {:effect :send-envelope :to p :envelope {:v 1}})
              (gen/elements ["peer-a" "peer-b" "subnet/dev"]))
    (gen/return {:effect :fx/stream-open :stream-id "s1"})
    (gen/return {:effect :fx/stream-send :stream-id "s1" :payload "hi"})
    (gen/return {:effect :fx/stream-close :stream-id "s1"})
    (gen/return {:effect :close-node :peer "peer-a"})
    (gen/return {:effect :fetch-blob :cid "abcd"})
    (gen/return {:effect :cache-put :cid "abcd" :bytes [1 2]})
    (gen/return {:effect :wal-append-fsync :record {:k 1}})
    (gen/return {:effect :crypto-sign :req-id "r1"})
    (gen/return {:effect :schedule-timer :id "t1" :delay-ms 100})
    (gen/return {:effect :cancel-timer :id "t1"})
    (gen/return {:effect :execute-plugin-invoke :service-id "svc/1"})
    (gen/return {:effect :execute-mealy-turn :session-id "m1"})
    (gen/return {:effect :swap-bundle :cid "cd8a"})
    (gen/return {:effect :emit-event :event {:type :ready}})
    (gen/return {:effect :rpc-reply :payload {:ok true}})
    (gen/return {:fx/type :fx/telemetry :op :emit-event :event {:x 1}})
    (gen/return {:effect :totally-unknown-legacy-fx :foo 1})
    (gen/return :not-a-map)]))

(deftest prop-fx-normalize-idempotent-and-total-test
  (testing "S1: fx/normalize-effect is total (every output conforms to the 10-family algebra), idempotent, and never silently drops unknown effects"
    (let [res (tc/quick-check
               120
               (prop/for-all [raw-fx (gen/vector gen-legacy-effect 0 25)]
                             (let [norm1 (fx/normalize-effects raw-fx)
                                   norm2 (fx/normalize-effects norm1)
                                   ishell-fx (fx/to-ishell-effects norm1)
                                   [k-st folded] (kernel/fold-diagnostics (kernel/init-kernel-state) norm1)
                                   diag (:diagnostics k-st)]
                               (and (= (count raw-fx) (count norm1))
                                    (every? fx/valid-effect? norm1)
                                    (= norm1 norm2)
                                    (every? shell/valid-effect? ishell-fx)
                                    (= (count norm1) (count folded))
                                    (= (long (:dropped diag))
                                       (reduce + 0 (vals (:causes diag)))))))
               :seed 20261221)]
      (is (:pass? res) (pr-str res))))
  (testing "S1: unknown or non-map effect becomes counted :fx/diagnose :unknown-effect-kind"
    (let [u1 (fx/normalize-effect {:effect :bogus-op :x 42})
          u2 (fx/normalize-effect "raw-string")]
      (is (= :fx/diagnose (:fx/type u1)))
      (is (= :unknown-effect-kind (:code u1)))
      (is (= :fx/diagnose (:fx/type u2)))
      (is (= :unknown-effect-kind (:code u2))))))

(defspec ^{:doc "BIP-060 W2-A: schema/effect-registry validates all 10 :fx/* families, rejects SC-4a persist secrets, and fx/diagnose? recognizes canonical + legacy diagnose."}
  prop-schema-effect-registry-and-diagnose-pred 50
  (prop/for-all [fam (gen/elements (vec schema/effect-families))
                 code (gen/elements [:bad-sig :stale-gen :rate-limited :invalid-input])
                 secret-k (gen/elements (vec schema/forbidden-persist-secret-keys))]
                (let [eff {:fx/type fam :op :test-op}
                      conf (schema/conform-effect eff)
                      bad-persist {:fx/type :fx/persist :payload {(keyword secret-k) "x"}}
                      bad-conf (schema/conform-effect bad-persist)]
                  (and (true? (:ok? conf))
                       (true? (schema/valid-effect? eff))
                       (false? (:ok? bad-conf))
                       (= :secret-persist-rejected (:error bad-conf))
                       (false? (schema/valid-effect? bad-persist))
                       (true? (fx/diagnose? {:fx/type :fx/diagnose :code code}))
                       (true? (fx/diagnose? {:effect :diagnose :reason code}))
                       (= (= fam :fx/diagnose) (fx/diagnose? eff))))))

(deftest schema-effect-registry-single-source-test
  (testing "BIP-060 W2-A: schema/effect-registry defines all 10 canonical :fx/* families with :doc/:req/:opt and matches fx/effect-families"
    (is (= #{:fx/send :fx/stream :fx/cas :fx/persist :fx/crypto
             :fx/timer :fx/exec :fx/host :fx/emit :fx/diagnose}
           (set (keys schema/effect-registry))))
    (is (= schema/effect-families fx/effect-families))
    (doseq [[k spec] schema/effect-registry]
      (is (string? (:doc spec)) (str "Missing :doc for " k))
      (is (map? (:req spec)) (str "Missing :req for " k))
      (is (map? (:opt spec)) (str "Missing :opt for " k)))
    (is (false? (schema/valid-effect? {:fx/type :fx/unknown})))
    (is (false? (schema/valid-effect? :not-a-map)))
    (is (false? (fx/diagnose? nil)))
    (is (false? (fx/diagnose? {:fx/type :fx/emit})))))

;; =============================================================================
;; 2. Return-Shape Lift Adapters & Mount Lens Combinator
;; =============================================================================

(deftest prop-lift-adapters-and-mount-lens-laws-test
  (testing "S1: return-shape adapters lift :commands, :effects, and light-node maps into [state' canonical-fx] without losing state or events"
    (let [res (tc/quick-check
               80
               (prop/for-all [counter (gen/choose 0 500)
                              env-n (gen/choose 0 4)
                              evt-n (gen/choose 0 4)
                              has-resp? gen/boolean
                              shape (gen/elements [:tuple :commands :effects :light])]
                             (let [st {:counter counter}
                                   envs (vec (repeat env-n {:type :chat :n counter}))
                                   evts (vec (repeat evt-n {"event" "ping" "n" counter}))
                                   raw (case shape
                                         :tuple [st [{:effect :diagnose :reason :bad-sig}]]
                                         :commands {:state st :commands [{:effect :send-envelope :to "p1"}]}
                                         :effects {:state st :effects [{:effect :wal-append-fsync :seq 1}]}
                                         :light (cond-> {:state st :net-envelopes envs :stdout-events evts}
                                                  has-resp? (assoc :response {"ok" true})))
                                   [st' out-fx] (fx/lift-result raw)
                                   expected-count (case shape
                                                    :light (+ env-n evt-n (if has-resp? 1 0))
                                                    1)]
                               (and (= st st')
                                    (= expected-count (count out-fx))
                                    (every? fx/valid-effect? out-fx))))
               :seed 20261222)]
      (is (:pass? res) (pr-str res))))

  (testing "S1: mount lens preserves untouched siblings, updates only mounted path, normalizes effects, and stamps :scope on diagnostics"
    (let [sub-reducer (fn [slice ev]
                        (if (= :fail (:op ev))
                          [slice [{:effect :diagnose :reason :sub-failed}]]
                          {:state (update slice :n (fnil inc 0))
                           :effects [{:effect :emit-event :event {:n (inc (or (:n slice) 0))}}]}))
          mounted (fx/mount [:durable :counter-slice] sub-reducer {:init-fn (constantly {:n 0})})
          res (tc/quick-check
               80
               (prop/for-all [sibling-v (gen/choose 1 1000)
                              ops (gen/vector (gen/elements [:inc :fail]) 1 20)]
                             (let [root0 {:durable {:other sibling-v} :ephemeral {:keep true}}
                                   [root' all-fx]
                                   (reduce (fn [[r acc] op]
                                             (let [[r' fxs] (mounted r {:op op})]
                                               [r' (into acc fxs)]))
                                           [root0 []]
                                           ops)
                                   inc-count (count (filter #(= :inc %) ops))
                                   fail-count (count (filter #(= :fail %) ops))
                                   diag-fx (filter fx/diagnose? all-fx)]
                               (and (= sibling-v (get-in root' [:durable :other]))
                                    (= {:keep true} (:ephemeral root'))
                                    (= inc-count (get-in root' [:durable :counter-slice :n] 0))
                                    (= fail-count (count diag-fx))
                                    (every? #(= [:durable :counter-slice] (:scope %)) diag-fx)
                                    (every? fx/valid-effect? all-fx))))
               :seed 20261223)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 3. Shared Window Utility (Monotonic HWM, Gap Window, Bounded Seen-Set)
;; =============================================================================

(deftest prop-window-hwm-gap-and-bounded-memory-test
  (testing "S1: Window enforces strictly monotonic HWM, gap-window boundary, replay rejection, and bounded stream count"
    (let [res (tc/quick-check
               80
               (prop/for-all [gap (gen/choose 2 16)
                              max-streams (gen/choose 2 6)
                              cmds (gen/vector
                                    (gen/tuple (gen/elements ["s1" "s2" "s3" "s4" "s5" "s6" "s7" "s8"])
                                               (gen/choose -1 40))
                                    1 40)]
                             (loop [w (window/init-window {:gap-window gap :max-streams max-streams})
                                    rem-cmds cmds]
                               (if (empty? rem-cmds)
                                 (<= (count (:streams w)) max-streams)
                                 (let [[sk sq] (first rem-cmds)
                                       prev-hwm (long (get-in w [:streams sk :hwm] 0))
                                       r (window/check-and-record-seq w sk sq)
                                       w' (:window r)
                                       next-hwm (long (get-in w' [:streams sk :hwm] 0))
                                       expected-ok? (and (pos? sq)
                                                         (> sq prev-hwm)
                                                         (<= (- sq prev-hwm) gap))]
                                   (if (and (= expected-ok? (boolean (:ok? r)))
                                            (if (:ok? r)
                                              (= sq next-hwm)
                                              (and (= prev-hwm next-hwm)
                                                   (some fx/diagnose? (:effects r))))
                                            (<= (count (:streams w')) max-streams))
                                     (recur w' (rest rem-cmds))
                                     false)))))
               :seed 20261224)]
      (is (:pass? res) (pr-str res))))

  (testing "S1: Window out-of-order mode accepts unseen seqs within gap window once and rejects duplicates and below-floor seqs"
    (let [w0 (window/init-window {:gap-window 4 :accept-out-of-order? true})
          r1 (window/check-and-record-seq w0 :peer-a 4)
          r2 (window/check-and-record-seq (:window r1) :peer-a 2)
          r3 (window/check-and-record-seq (:window r2) :peer-a 2)
          r4 (window/check-and-record-seq (:window r3) :peer-a 8)
          r5 (window/check-and-record-seq (:window r4) :peer-a 1)]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (false? (:ok? r3)))
      (is (= :window-seq-replay (:error r3)))
      (is (true? (:ok? r4)))
      (is (false? (:ok? r5)))
      (is (= :window-seq-too-old (:error r5)))))

  (testing "S1: Window bounded FIFO/TTL seen-set never exceeds max-seen and expires entries deterministically"
    (let [res (tc/quick-check
               80
               (prop/for-all [max-seen (gen/choose 2 10)
                              ttl-ms (gen/elements [nil 50 100])
                              steps (gen/vector (gen/tuple (gen/choose 1 15) (gen/choose 0 40)) 1 40)]
                             (loop [w (window/init-window {:max-seen max-seen :ttl-ms ttl-ms})
                                    now-ms 1000
                                    rem-steps steps]
                               (if (empty? rem-steps)
                                 (and (<= (count (:seen-map w)) max-seen)
                                      (= (count (:seen-map w)) (count (:seen-order w))))
                                 (let [[id-n dt] (first rem-steps)
                                       t (+ now-ms dt)
                                       id (str "m-" id-n)
                                       r (window/check-and-record-id w id t)
                                       w' (:window r)]
                                   (if (and (<= (count (:seen-map w')) max-seen)
                                            (= (count (:seen-map w')) (count (:seen-order w')))
                                            (or (:ok? r)
                                                (some #(= :window-duplicate-id (:code %)) (:effects r))))
                                     (recur w' t (rest rem-steps))
                                     false)))))
               :seed 20261225)]
      (is (:pass? res) (pr-str res)))))

;; =============================================================================
;; 4. Shared Bucket Utility (Exact Token Bucket + Concurrency Leases)
;; =============================================================================

(deftest prop-bucket-rate-limit-and-concurrency-invariants-test
  (testing "S1: Bucket token counts stay within [0..capacity], clamp backwards clocks, bound keys <= max-keys, and emit :fx/diagnose on rejection"
    (let [res (tc/quick-check
               80
               (prop/for-all [cap (gen/choose 2 20)
                              refill (gen/choose 1 5)
                              max-keys (gen/choose 2 5)
                              ops (gen/vector
                                   (gen/tuple (gen/elements [:k1 :k2 :k3 :k4 :k5 :k6])
                                              (gen/choose -500 2000)
                                              (gen/choose 1 5))
                                   1 40)]
                             (loop [b (bucket/init-buckets {:capacity cap :refill-per-sec refill :max-keys max-keys})
                                    now-ms 10000
                                    rem-ops ops]
                               (if (empty? rem-ops)
                                 (<= (count (:tokens b)) max-keys)
                                 (let [[k dt cost] (first rem-ops)
                                       t (+ now-ms dt)
                                       r (bucket/consume-token b k t cost)
                                       b' (:buckets r)
                                       rem-tok (long (:remaining-tokens r))]
                                   (if (and (<= 0 rem-tok cap)
                                            (<= (count (:tokens b')) max-keys)
                                            (or (:ok? r)
                                                (some #(= :bucket-rate-limited (:code %)) (:effects r))))
                                     (recur b' (max now-ms t) (rest rem-ops))
                                     false)))))
               :seed 20261226)]
      (is (:pass? res) (pr-str res))))

  (testing "S1: Bucket concurrency leases enforce <= max-concurrency, reject duplicates, and count unknown releases"
    (let [b0 (bucket/init-buckets {:max-concurrency 2})
          r1 (bucket/acquire-lease b0 [:alice :plugin] "l1")
          r2 (bucket/acquire-lease (:buckets r1) [:alice :plugin] "l2")
          r-dup (bucket/acquire-lease (:buckets r2) [:alice :plugin] "l2")
          r-cap (bucket/acquire-lease (:buckets r2) [:alice :plugin] "l3")
          r-rel (bucket/release-lease (:buckets r2) [:alice :plugin] "l1")
          r-unk (bucket/release-lease (:buckets r-rel) [:alice :plugin] "missing")
          r3 (bucket/acquire-lease (:buckets r-rel) [:alice :plugin] "l3")]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (false? (:ok? r-dup)))
      (is (= :bucket-duplicate-lease (:error r-dup)))
      (is (false? (:ok? r-cap)))
      (is (= :bucket-concurrency-exceeded (:error r-cap)))
      (is (true? (:ok? r-rel)))
      (is (false? (:ok? r-unk)))
      (is (= :bucket-unknown-lease (:error r-unk)))
      (is (true? (:ok? r3)))))

  (testing "S1 r2 (Nexus M1): acquire-lease enforces <= max-keys ceiling fail-closed with :bucket-max-keys-exceeded"
    (let [res (tc/quick-check
               80
               (prop/for-all [max-k (gen/choose 1 5)
                              max-c (gen/choose 1 3)
                              ops (gen/vector
                                   (gen/tuple (gen/elements [:a :b :c :d :e :f :g :h])
                                              (gen/elements [:acq :rel])
                                              (gen/elements ["l1" "l2" "l3" "l4"]))
                                   1 40)]
                             (loop [b (bucket/init-buckets {:max-keys max-k :max-concurrency max-c})
                                    rem-ops ops]
                               (if (empty? rem-ops)
                                 (<= (count (:leases b)) max-k)
                                 (let [[k action lid] (first rem-ops)
                                       r (if (= action :acq)
                                           (bucket/acquire-lease b k lid)
                                           (bucket/release-lease b k lid))
                                       b' (:buckets r)]
                                   (if (and (<= (count (:leases b')) max-k)
                                            (or (:ok? r)
                                                (some fx/diagnose? (:effects r))))
                                     (recur b' (rest rem-ops))
                                     false)))))
               :seed 20261227)]
      (is (:pass? res) (pr-str res)))
    (let [b0 (bucket/init-buckets {:max-keys 2 :max-concurrency 2})
          r1 (bucket/acquire-lease b0 :k1 "l1")
          r2 (bucket/acquire-lease (:buckets r1) :k2 "l1")
          r-same (bucket/acquire-lease (:buckets r2) :k2 "l2")
          r-max (bucket/acquire-lease (:buckets r-same) :k3 "l1")]
      (is (true? (:ok? r1)))
      (is (true? (:ok? r2)))
      (is (true? (:ok? r-same)))
      (is (false? (:ok? r-max)))
      (is (= :bucket-max-keys-exceeded (:error r-max)))
      (is (some #(= :bucket-max-keys-exceeded (:code %)) (:effects r-max)))
      (is (= 2 (count (get-in r-max [:buckets :leases]))))))

  (testing "S1 r2 (Nexus L1): consume-token clamps huge elapsed-ms without overflow on JVM/CLJS"
    (let [b0 (bucket/init-buckets {:capacity 10 :refill-per-sec 100000})
          r1 (bucket/consume-token b0 :k1 1000 10)
          r2 (bucket/consume-token (:buckets r1) :k1 1000000000000000 5)]
      (is (true? (:ok? r1)))
      (is (= 0 (:remaining-tokens r1)))
      (is (true? (:ok? r2)))
      (is (= 5 (:remaining-tokens r2))))))

;; =============================================================================
;; 5. Static CI Purity & Diagnostics Ratchet (`d0161f8` Baseline = 843)
;; =============================================================================

#?(:clj
   (deftest bip059-s1-purity-and-diagnostics-ratchet-test
     (testing "S1 modules have zero atoms, zero wall-clock calls, and zero hand-written :diagnostics updates"
       (doseq [path ["src/bitecho/fx.cljc"
                     "src/bitecho/util/window.cljc"
                     "src/bitecho/util/bucket.cljc"]]
         (let [src (slurp path)]
           (is (not (re-find #"\((?:atom|swap!|reset!|volatile!|vreset!)\b" src))
               (str "Rule 2 violation (stateful atom) in " path))
           (is (not (re-find #"System/currentTimeMillis|js/Date" src))
               (str "Rule 2 violation (wall-clock call) in " path))
           (is (not (re-find #"update-in[^\n]*:diagnostics" src))
               (str "BIP-059 S1 ratchet violation (hand-written :diagnostics update) in " path)))))

     (testing "BIP-059 S1 diagnostics ratchet: repo-wide hand-written `update-in ... :diagnostics` count never exceeds d0161f8 baseline (843)"
       (let [src-files (->> (file-seq (io/file "src/bitecho"))
                            (filter #(and (.isFile ^java.io.File %)
                                          (or (str/ends-with? (.getName ^java.io.File %) ".clj")
                                              (str/ends-with? (.getName ^java.io.File %) ".cljc")
                                              (str/ends-with? (.getName ^java.io.File %) ".cljs")))))
             diag-sites (reduce
                         (fn [acc ^java.io.File f]
                           (+ acc (count (filter #(re-find #"update-in.*:diagnostics" %)
                                                 (str/split-lines (slurp f))))))
                         0
                         src-files)]
         (is (<= diag-sites 843)
             (str "BIP-059 S1 diagnostics ratchet regression: found " diag-sites
                  " `update-in ... :diagnostics` sites (ceiling 843 from d0161f8). "
                  "Emit :fx/diagnose effects folded by kernel/fold-diagnostics instead."))))))
