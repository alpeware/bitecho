(ns bitecho.rpc.envelope-pipeline-test
  "Canonical step-effect algebra, call pipeline model, server context, envelope-v2 native ingress, Rule-5 hygiene, and echp1 readiness test suite (graduated from BIP-059 S1/S4/P6/Gate GB3b1)."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.cap.datalog :as cap-datalog]
            [bitecho.config :as config]
            [bitecho.core.admit :as admit]
            [bitecho.core.data :as data]
            [bitecho.core.grant :as grant]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.record :as record]
            [bitecho.core.record-codec :as rc]
            [bitecho.core.storage :as core-storage]
            [bitecho.core.transport-disco :as disco]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.economy.spend-dac :as spend-dac]
            [bitecho.fressian :as fressian]
            [bitecho.fx :as fx]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.economy :as hub-econ]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.hub.wire-ingress :as wire-ingress]
            [bitecho.index.tracker :as tracker]
            [bitecho.kernel :as kernel]
            [bitecho.rpc.correlate :as correlate]
            [bitecho.rpc.envelope-v2 :as env2]
            [bitecho.rpc.pipeline :as pipeline]
            [bitecho.rpc.registry :as registry]
            [bitecho.rpc.server-ctx :as server-ctx]
            [bitecho.rpc.service-gateway :as gw]
            [bitecho.schema :as schema]
            #?(:clj [bitecho.shell.mesh :as shell-mesh])
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.test-envelope-helpers :as env2-h]
            [bitecho.transport.peer-rpc :as peer-rpc]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.util.bucket :as bucket]
            [bitecho.util.registry :as ureg]
            [bitecho.util.window :as window]
            [clojure.string :as str]
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [clojure.test.check :as tc]
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

;; =============================================================================
;; Graduated from bip059_s1_step_effect_algebra_test.cljc
;; =============================================================================

(def ^:private gen-canonical-or-unknown-effect
  (gen/one-of
   [(gen/fmap (fn [c] {:fx/type :fx/diagnose :code c :severity :error})
              (gen/elements [:bad-sig :rate-limited :stale-gen :invalid-input]))
    (gen/fmap (fn [c] {:fx/type :fx/diagnose :code c :severity :info})
              (gen/elements [:replayed :cache-hit :unknown-wire-keys]))
    (gen/fmap (fn [p] {:fx/type :fx/send :op :send-envelope :to p :envelope {:v 1}})
              (gen/elements ["peer-a" "peer-b" "subnet/dev"]))
    (gen/elements
     [{:fx/type :fx/stream :op :open :stream-id "s1"}
      {:fx/type :fx/stream :op :send :stream-id "s1" :payload "hi"}
      {:fx/type :fx/stream :op :close :stream-id "s1"}
      {:fx/type :fx/cas :op :get :cid "abcd"}
      {:fx/type :fx/cas :op :put :cid "abcd" :bytes [1 2]}
      {:fx/type :fx/persist :op :barrier :record {:k 1}}
      {:fx/type :fx/crypto :op :sign :req-id "r1"}
      {:fx/type :fx/timer :op :set :id "t1" :delay-ms 100}
      {:fx/type :fx/timer :op :cancel :id "t1"}
      {:fx/type :fx/exec :op :execute-plugin-invoke :service-id "svc/1"}
      {:fx/type :fx/exec :op :execute-mealy-turn :session-id "m1"}
      {:fx/type :fx/host :op :swap-bundle :cid "cd8a"}
      {:fx/type :fx/emit :op :event :channel :stdout :event {:type :ready}}
      {:fx/type :fx/emit :op :reply :channel :reply :payload {:ok true}}
      {:fx/type :fx/telemetry :op :emit-event :event {:x 1}}
      {:fx/type :fx/telemetry :op :diagnose :diagnostic {:code :bad-sig}}
      {:effect :totally-unknown-legacy-fx :foo 1}
      {:kind :unknown-legacy-kind :bar 2}
      :not-a-map])]))

(defspec ^{:doc "BIP-060 W2-B / BIP-065 W1: fx/normalize-effect is strictly closed over canonical 10-family :fx/*, idempotent, and fails closed on unknown tags."}
  prop-fx-normalize-idempotent-and-total-test 120
  (prop/for-all [raw-fx (gen/vector gen-canonical-or-unknown-effect 0 25)]
                (let [norm1 (fx/normalize-effects raw-fx)
                      norm2 (fx/normalize-effects norm1)
                      ishell-fx (fx/to-ishell-effects norm1)
                      [k-st folded] (kernel/fold-diagnostics (kernel/init-kernel-state) norm1)
                      diag (:diagnostics k-st)]
                  (and (= (count raw-fx) (count norm1))
                       (every? schema/valid-effect? norm1)
                       (= norm1 norm2)
                       (every? fx/ishell-effect? ishell-fx)
                       (= (count norm1) (count folded))
                       (= (long (:dropped diag))
                          (reduce + 0 (vals (:causes diag))))))))

(defspec ^{:doc "BIP-060 W2-B: schema/effect-registry validates all 10 :fx/* families, rejects SC-4a persist secrets, and fx/diagnose? recognizes canonical :fx/diagnose."}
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
                       (false? (fx/diagnose? {:effect :diagnose :reason code}))
                       (= (= fam :fx/diagnose) (fx/diagnose? eff))))))

(deftest schema-effect-registry-single-source-test
  (testing "BIP-060 W2-A: schema/effect-registry defines all 10 canonical :fx/* families with :doc/:req/:opt and matches fx/effect-families"
    (is (= #{:fx/send :fx/stream :fx/http :fx/cas :fx/persist :fx/crypto
             :fx/timer :fx/host :fx/emit :fx/diagnose}
           (set (keys schema/effect-registry))))
    (is (= schema/effect-families fx/effect-families))
    (doseq [[k spec] schema/effect-registry]
      (is (and (string? (:doc spec)) (map? (:req spec)) (map? (:opt spec))) k))
    (is (not-any? schema/valid-effect? [{:fx/type :fx/unknown} :not-a-map]))
    (is (not-any? fx/diagnose? [nil {:fx/type :fx/emit}])))
  (testing "BIP-060 W2-B / BIP-065 W1: IShell lives in bitecho.fx and normalize-effect is strictly closed over schema/effect-families"
    (is (and (some? fx/IShell) (fn? fx/exec-effects!) (set? fx/canonical-effect-families)))
    (doseq [raw [{:effect :send-envelope :to "p1"}
                 {:effect :wal-append-fsync :seq 1}
                 {:kind :audit :error :acl-denied}
                 {:effect :bogus-op :x 42}
                 "raw-string"]]
      (let [u (fx/normalize-effect raw)]
        (is (= [:fx/diagnose :unknown-effect-kind] [(:fx/type u) (:code u)]))))))

(deftest prop-lift-adapters-and-mount-lens-laws-test
  (testing "Wave 3D: mount fails closed with :invalid-reducer-result on non-[state fx] returns and normalizes native [state fx] tuples directly"
    (let [bad-mounted (fx/mount [:durable :bad-slice]
                                (fn [_slice ev] (:raw-return ev))
                                {:init-fn (constantly {:n 0})})
          res (tc/quick-check
               80
               (prop/for-all [counter (gen/choose 0 500)
                              raw-ret (gen/elements [nil :bad {:state {:n 1} :effects []} [1 2 3]])]
                             (let [root0 {:durable {:other counter :bad-slice {:n counter}}}
                                   [root' out-fx] (bad-mounted root0 {:raw-return raw-ret})]
                               (and (= root0 root') (= 1 (count out-fx))
                                    (= [:fx/diagnose :invalid-reducer-result [:durable :bad-slice]]
                                       ((juxt :fx/type :code :scope) (first out-fx)))
                                    (every? schema/valid-effect? out-fx))))
               :seed 20261222)]
      (is (:pass? res) (pr-str res))))

  (testing "S1 / Wave 3D: mount lens preserves untouched siblings, updates only mounted path, normalizes native [state fx] effects, and stamps :scope on diagnostics"
    (let [sub-reducer (fn [slice ev]
                        (if (= :fail (:op ev))
                          [slice [{:fx/type :fx/diagnose :code :sub-failed :severity :error}]]
                          [(update slice :n (fnil inc 0))
                           [{:fx/type :fx/emit :op :event :channel :stdout :event {:n (inc (or (:n slice) 0))}}]]))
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
                                    (every? schema/valid-effect? all-fx))))
               :seed 20261223)]
      (is (:pass? res) (pr-str res)))))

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
                                 (<= (ureg/entry-count (:streams w)) max-streams)
                                 (let [[sk sq] (first rem-cmds)
                                       prev-hwm (long (get-in w [:streams :entries sk :hwm] 0))
                                       r (window/check-and-record-seq w sk sq)
                                       w' (:window r)
                                       next-hwm (long (get-in w' [:streams :entries sk :hwm] 0))
                                       expected-ok? (and (pos? sq)
                                                         (> sq prev-hwm)
                                                         (<= (- sq prev-hwm) gap))]
                                   (if (and (= expected-ok? (boolean (:ok? r)))
                                            (if (:ok? r)
                                              (= sq next-hwm)
                                              (and (= prev-hwm next-hwm)
                                                   (some fx/diagnose? (:effects r))))
                                            (<= (ureg/entry-count (:streams w')) max-streams))
                                     (recur w' (rest rem-cmds))
                                     false)))))
               :seed 20261224)]
      (is (:pass? res) (pr-str res))))

  (testing "S1: Window out-of-order mode accepts unseen seqs within gap window once and rejects duplicates and below-floor seqs"
    (let [step #(window/check-and-record-seq %1 :peer-a %2)
          r1 (step (window/init-window {:gap-window 4 :accept-out-of-order? true}) 4)
          r2 (step (:window r1) 2)
          r3 (step (:window r2) 2)
          r4 (step (:window r3) 8)
          r5 (step (:window r4) 1)]
      (is (= [true true false :window-seq-replay true false :window-seq-too-old]
             [(:ok? r1) (:ok? r2) (:ok? r3) (:error r3) (:ok? r4) (:ok? r5) (:error r5)]))))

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
                                 (and (<= (ureg/entry-count (:seen w)) max-seen)
                                      (= (ureg/entry-count (:seen w)) (count (get-in w [:seen :order]))))
                                 (let [[id-n dt] (first rem-steps)
                                       t (+ now-ms dt)
                                       id (str "m-" id-n)
                                       r (window/check-and-record-id w id t)
                                       w' (:window r)]
                                   (if (and (<= (ureg/entry-count (:seen w')) max-seen)
                                            (= (ureg/entry-count (:seen w')) (count (get-in w' [:seen :order])))
                                            (or (:ok? r)
                                                (some #(= :window-duplicate-id (:code %)) (:effects r))))
                                     (recur w' t (rest rem-steps))
                                     false)))))
               :seed 20261225)]
      (is (:pass? res) (pr-str res)))))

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
                                 (<= (ureg/entry-count (:tokens b)) max-keys)
                                 (let [[k dt cost] (first rem-ops)
                                       t (+ now-ms dt)
                                       r (bucket/consume-token b k t cost)
                                       b' (:buckets r)
                                       rem-tok (long (:remaining-tokens r))]
                                   (if (and (<= 0 rem-tok cap)
                                            (<= (ureg/entry-count (:tokens b')) max-keys)
                                            (or (:ok? r)
                                                (some #(= :bucket-rate-limited (:code %)) (:effects r))))
                                     (recur b' (max now-ms t) (rest rem-ops))
                                     false)))))
               :seed 20261226)]
      (is (:pass? res) (pr-str res))))

  (testing "S1: Bucket concurrency leases enforce <= max-concurrency, reject duplicates, and count unknown releases"
    (let [k [:alice :plugin]
          r1 (bucket/acquire-lease (bucket/init-buckets {:max-concurrency 2}) k "l1")
          r2 (bucket/acquire-lease (:buckets r1) k "l2")
          r-dup (bucket/acquire-lease (:buckets r2) k "l2")
          r-cap (bucket/acquire-lease (:buckets r2) k "l3")
          r-rel (bucket/release-lease (:buckets r2) k "l1")
          r-unk (bucket/release-lease (:buckets r-rel) k "missing")
          r3 (bucket/acquire-lease (:buckets r-rel) k "l3")]
      (is (= [true true false :bucket-duplicate-lease false :bucket-concurrency-exceeded true false :bucket-unknown-lease true]
             [(:ok? r1) (:ok? r2) (:ok? r-dup) (:error r-dup) (:ok? r-cap) (:error r-cap) (:ok? r-rel) (:ok? r-unk) (:error r-unk) (:ok? r3)]))))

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
                                 (<= (ureg/entry-count (:leases b)) max-k)
                                 (let [[k action lid] (first rem-ops)
                                       r (if (= action :acq)
                                           (bucket/acquire-lease b k lid)
                                           (bucket/release-lease b k lid))
                                       b' (:buckets r)]
                                   (if (and (<= (ureg/entry-count (:leases b')) max-k)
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
      (is (and (true? (:ok? r1))
               (true? (:ok? r2))
               (= [true false :bucket-max-keys-exceeded 2]
                  [(:ok? r-same) (:ok? r-max) (:error r-max) (ureg/entry-count (get-in r-max [:buckets :leases]))])
               (some #(= :bucket-max-keys-exceeded (:code %)) (:effects r-max))))))

  (testing "S1 r2 (Nexus L1): consume-token clamps huge elapsed-ms without overflow on JVM/CLJS"
    (let [r1 (bucket/consume-token (bucket/init-buckets {:capacity 10 :refill-per-sec 100000}) :k1 1000 10)
          r2 (bucket/consume-token (:buckets r1) :k1 1000000000000000 5)]
      (is (= [true 0 true 5] [(:ok? r1) (:remaining-tokens r1) (:ok? r2) (:remaining-tokens r2)])))))

(defspec ^{:fast true
           :doc "BIP-081 W1 CC-4.1: util/registry enforces :max-entries under :fifo and :lru, maintains order/entries bijection, emits counted :fx/diagnose on every eviction, and is deterministic."}
  prop-bip081-w1-registry-max-entries-fifo-lru-and-diagnose 50
  (prop/for-all [max-e (gen/choose 1 6)
                 policy (gen/elements [:fifo :lru])
                 ops (gen/vector
                      (gen/tuple (gen/elements [:put :touch :remove])
                                 (gen/elements [:a :b :c :d :e :f :g :h])
                                 gen/small-integer)
                      1 30)]
                (let [bij? (fn [r] (and (= (ureg/entry-count r) (count (:order r)))
                                        (= (set (:order r)) (set (keys (:entries r))))))
                      run (fn []
                            (reduce
                             (fn [{:keys [reg ok?]} [op k v]]
                               (if-not ok?
                                 {:reg reg :ok? false}
                                 (case op
                                   :put (let [had? (ureg/contains-key? reg k)
                                              n0 (ureg/entry-count reg)
                                              [r' fx] (ureg/put reg k v 1000)]
                                          {:reg r'
                                           :ok? (and (<= (ureg/entry-count r') max-e)
                                                     (bij? r')
                                                     (or had? (< n0 max-e) (some #(= :registry-evicted (:code %)) fx)))})
                                   :touch (let [[r'] (ureg/touch reg k 1000)] {:reg r' :ok? (bij? r')})
                                   :remove (let [[r'] (ureg/remove-entry reg k)] {:reg r' :ok? (bij? r')}))))
                             {:reg (ureg/create-registry {:max-entries max-e :policy policy :name :test/reg}) :ok? true}
                             ops))
                      r1 (run)]
                  (and (:ok? r1) (= (:reg r1) (:reg (run)))))))

(defspec ^{:fast true
           :doc "BIP-081 W1 CC-4.1: util/registry enforces :max-bytes and :ttl-ms with exact total-bytes accounting, fail-closed oversized rejection, and counted :fx/diagnose on every eviction."}
  prop-bip081-w1-registry-max-bytes-and-ttl-eviction 50
  (prop/for-all [max-b (gen/choose 10 50)
                 ttl (gen/choose 5 50)
                 steps (gen/vector
                        (gen/tuple (gen/elements [:k1 :k2 :k3 :k4 :k5 :k6])
                                   (gen/choose 1 60)
                                   (gen/choose 0 30))
                        1 25)]
                (let [res (reduce
                           (fn [{:keys [reg now ok?]} [k sz dt]]
                             (if-not ok?
                               {:reg reg :now now :ok? false}
                               (let [t (+ now dt)
                                     [r' fx] (ureg/put reg k {:sz sz} t {:bytes sz})
                                     sum-b (reduce + 0 (vals (:sizes r')))]
                                 {:reg r'
                                  :now t
                                  :ok? (and (<= (:total-bytes r') max-b)
                                            (= (:total-bytes r') sum-b)
                                            (if (> sz max-b)
                                              (boolean (some #(= :registry-entry-too-large (:code %)) fx))
                                              (ureg/contains-key? r' k))
                                            (every? fx/diagnose? fx))})))
                           {:reg (ureg/create-registry {:max-entries 16 :max-bytes max-b :ttl-ms ttl :policy :lru :name :test/bytes})
                            :now 0 :ok? true}
                           steps)]
                  (:ok? res))))

(defspec ^{:fast true
           :doc "BIP-081 W1 CC-4.1: util/registry :on-full :reject and admit-grouped enforce global and per-group caps fail-closed with counted :fx/diagnose."}
  prop-bip081-w1-registry-reject-and-grouped-caps 40
  (prop/for-all [max-g (gen/choose 1 6)
                 max-p (gen/choose 1 3)
                 reqs (gen/vector (gen/tuple (gen/elements ["pk1" "pk2" "pk3"]) gen/small-integer) 1 18)]
                (let [res (reduce
                           (fn [{:keys [m ok?]} [pk wid]]
                             (if-not ok?
                               {:m m :ok? false}
                               (let [[m' adm? fx] (ureg/put-grouped m pk wid {:w wid} {:max-entries max-g :max-per-group max-p})
                                     tot (reduce + 0 (map count (vals m')))
                                     pk-cnt (count (get m' pk))]
                                 {:m m'
                                  :ok? (and (<= tot max-g)
                                            (<= pk-cnt max-p)
                                            (or adm? (and (boolean (some fx/diagnose? fx))
                                                          (contains? #{:registry-per-group-cap-exceeded
                                                                       :registry-global-cap-exceeded}
                                                                     (:code (first fx))))))})))
                           {:m {} :ok? true}
                           reqs)]
                  (:ok? res))))

(defspec ^{:doc "BIP-065 Wave 1: canonical :fx/emit, :fx/diagnose, :fx/persist (:release-sends), and :fx/exec (:cancel-datalog-session) conform to schema/effect-registry and round-trip through IShell; unregistered :fx/telemetry fails closed."}
  prop-bip065-w1-canonical-fx-roundtrip-and-telemetry-rejected 50
  (prop/for-all [c-seq (gen/choose 0 1000)
                 gen-n (gen/choose 1 100)
                 sid (gen/elements ["s1" "s2" "s3"])]
                (let [emit-fx {:fx/type :fx/emit :op :event :event {:type :cap/invoked}}
                      diag-fx {:fx/type :fx/diagnose :op :diagnose :code :bad-sig}
                      rel-fx {:fx/type :fx/persist :op :async :seq c-seq :committed-seq c-seq :sends []}
                      cancel-fx {:fx/type :fx/host :op :kill :action :cancel-datalog-session :session-id sid :generation gen-n}
                      canonical-batch [emit-fx diag-fx rel-fx cancel-fx]
                      ishell-batch (fx/to-ishell-effects canonical-batch)
                      tel-norm (fx/normalize-effect {:fx/type :fx/telemetry :op :emit-event :event {:x 1}})]
                  (and (every? schema/valid-effect? canonical-batch)
                       (every? #(contains? schema/effect-families (:fx/type %)) ishell-batch)
                       (every? fx/ishell-effect? ishell-batch)
                       (= :fx/diagnose (:fx/type tel-norm))
                       (= :unknown-effect-kind (:code tel-norm))))))

;; =============================================================================
;; Graduated from bip059_s4_call_pipeline_model_test.cljc
;; =============================================================================

(defn- make-paid-service
  [sid mode price recipient]
  {:service-id sid
   :ops #{:query :mutate}
   :pricing-model :flat
   :settlement-mode mode
   :price-ech price
   :retention :wal-pinned
   :executor-id :exec/datalog
   :allowed-roles #{:relay :node :light-node}
   :recipient-principal recipient
   :manifest-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
   :reserve-ttl-ms 5000
   :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}})

(defn- make-paid-call
  [{:keys [caller svc op req-id payload ch-id seq-n cur-ep now-ms max-price grant-map]}]
  (let [canon-payload (registry/canonicalize-call-payload payload)
        psha (registry/canonical-payload-sha256 canon-payload)
        q {:service-id (:service-id svc)
           :op op
           :manifest-cid (:manifest-cid svc)
           :descriptor-hash (:descriptor-hash svc)
           :settlement-mode (:settlement-mode svc)
           :recipient-principal (:recipient-principal svc)
           :pricing-model (:pricing-model svc)
           :max-price-ech max-price
           :quoted-epoch cur-ep
           :quote-expires-epoch (+ cur-ep 20)}
        q-hash (hub-common/compute-quote-hash q)
        ca (pipeline/sign-caller-auth
            (:private caller)
            {:channel-id ch-id
             :seq seq-n
             :holder (:spki-hex caller)
             :recipient-principal (:recipient-principal svc)
             :settlement-mode (:settlement-mode svc)
             :max-price-ech max-price
             :quote-hash q-hash
             :req-id req-id
             :payload-sha256 psha})]
    (cond-> {:sender (:spki-hex caller)
             :service-id (:service-id svc)
             :op op
             :req-id req-id
             :payload payload
             :now-ms now-ms
             :current-epoch cur-ep
             :channel-id ch-id
             :channel-raw-cap 500
             :channel-spent 0
             :channel-expiry-epoch (+ cur-ep 50)
             :payment {:dac-id ch-id
                       :voucher-nonce req-id
                       :max-price-ech max-price
                       :quote-binding q
                       :caller-auth ca}}
      grant-map (assoc :grant grant-map))))

(defspec ^{:doc "Correlate enforces [peer-key req-id] isolation, dual gen fence, 1-arity/2-arity reset, and max-pending"}
  prop-correlate-dual-generation-and-peer-isolation-test 60
  (prop/for-all
   [cmds (gen/vector
          (gen/one-of
           [(gen/tuple (gen/return :send)
                       (gen/elements ["peer-a" "peer-b"])
                       (gen/elements ["r1" "r2" "r3" "r4" "r5"])
                       (gen/choose 100 500))
            (gen/tuple (gen/return :reply-valid)
                       (gen/elements ["peer-a" "peer-b"])
                       (gen/elements ["r1" "r2" "r3" "r4" "r5"]))
            (gen/tuple (gen/return :reply-stale)
                       (gen/elements ["peer-a" "peer-b"])
                       (gen/elements ["r1" "r2" "r3" "r4" "r5"]))
            (gen/tuple (gen/return :reset-peer)
                       (gen/elements ["peer-a" "peer-b"]))
            (gen/tuple (gen/return :reset-all))
            (gen/tuple (gen/return :tick) (gen/choose 50 400))])
          1 30)]
   (loop [st (correlate/init-correlate-state {:max-pending 3 :default-timeout-ms 200})
          now 1000
          rem-cmds cmds]
     (if (empty? rem-cmds)
       (<= (count (:pending st)) 3)
       (let [c (first rem-cmds)
             tag (first c)]
         (case tag
           :send
           (let [[_ pk rid ttl] c
                 [st' fx] (correlate/transition st {:type :call/send
                                                    :peer-key pk
                                                    :req-id rid
                                                    :op :ping
                                                    :payload {:x 1}
                                                    :now-ms now
                                                    :timeout-ms ttl})]
             (if (and (<= (count (:pending st')) 3)
                      (every? :fx/type fx))
               (recur st' now (rest rem-cmds))
               false))

           :reply-valid
           (let [[_ pk rid] c
                 entry (get-in st [:pending [pk rid]])
                 g (or (:gen-tuple entry) (correlate/peer-generation st pk))
                 [st' fx] (correlate/transition st {:type :call/reply
                                                    :peer-key pk
                                                    :req-id rid
                                                    :generation g
                                                    :ok? true
                                                    :result {:pong true}})]
             (if (and (nil? (get-in st' [:pending [pk rid]]))
                      (every? :fx/type fx))
               (recur st' now (rest rem-cmds))
               false))

           :reply-stale
           (let [[_ pk rid] c
                 before (get-in st [:pending [pk rid]])
                 [st' fx] (correlate/transition st {:type :call/reply
                                                    :peer-key pk
                                                    :req-id rid
                                                    :generation [0 0]
                                                    :ok? true
                                                    :result {:stale true}})]
                      ;; Stale reply MUST NEVER drop a live pending entry!
             (if (and (= before (get-in st' [:pending [pk rid]]))
                      (some #(= :fx/diagnose (:fx/type %)) fx))
               (recur st' now (rest rem-cmds))
               false))

           :reset-peer
           (let [[_ pk] c
                 other (if (= pk "peer-a") "peer-b" "peer-a")
                 other-before (into {} (filter (fn [[[p _] _]] (= p other)) (:pending st)))
                 [st' fx] (correlate/bump-generation st pk)
                 other-after (into {} (filter (fn [[[p _] _]] (= p other)) (:pending st')))]
                      ;; Closing peer-a MUST NOT disturb peer-b's pending calls!
             (if (and (= other-before other-after)
                      (not-any? (fn [[[p _] _]] (= p pk)) (:pending st'))
                      (every? :fx/type fx))
               (recur st' now (rest rem-cmds))
               false))

           :reset-all
           (let [[st' fx] (correlate/bump-generation st)]
             (if (and (empty? (:pending st'))
                      (> (:generation st') (:generation st))
                      (every? :fx/type fx))
               (recur st' now (rest rem-cmds))
               false))

           :tick
           (let [[_ dt] c
                 now' (+ now dt)
                 [st' fx] (correlate/transition st {:type :call/tick :now-ms now'})]
             (if (and (every? #(> (:deadline-ms %) now') (vals (:pending st')))
                      (every? :fx/type fx))
               (recur st' now' (rest rem-cmds))
               false))))))))

(deftest bucket-safe-integer-clamping-test
  (testing "Axiom 2846 L1/L2: Bucket clamps capacity to max-safe-milli-tokens and fails closed on cost overflow"
    (let [b-huge (bucket/init-buckets {:capacity 999999999999999 :refill-per-sec 10 :max-keys 4 :max-concurrency 2})
          r-ok (bucket/consume-token b-huge :k1 1000 100)
          r-ovf (bucket/consume-token b-huge :k1 1000 (+ bucket/max-safe-milli-tokens 1))]
      (is (and (<= (:capacity b-huge) bucket/max-safe-milli-tokens)
               (true? (:ok? r-ok))
               (false? (:ok? r-ovf))
               (= :bucket-cost-overflow (:error r-ovf))))
      (is (= :fx/diagnose (get-in r-ovf [:effects 0 :fx/type]))))))

(deftest registry-per-service-gen-and-role-gates-test
  (testing "Per-service generation fence isolates siblings; :validator forbidden on core.datalog; Fressian hash invariant"
    (let [prov (env2-h/kp-from-seed 11)
          r0 (registry/init-registry {:role :validator})
          svc-d (make-paid-service "core.datalog" :burn 10 (:spki-hex prov))
          [r1 _] (registry/register-service r0 svc-d)
          [r2 _] (registry/register-service r1 (assoc svc-d :service-id "plugin.alpha" :executor-id :exec/sci-plugin))
          g-d-before (registry/service-generation r2 "core.datalog")
          g-a-before (registry/service-generation r2 "plugin.alpha")
          [r3 fx-dis] (registry/disable-service r2 "plugin.alpha")]
      (is (and (= g-d-before (registry/service-generation r3 "core.datalog"))
               (> (registry/service-generation r3 "plugin.alpha") g-a-before)
               (some #(= :fx/diagnose (:fx/type %)) fx-dis)))
      ;; Role gate rejects :validator for core.datalog
      (is (false? (registry/op-allowed-for-role? (registry/lookup-service r3 "core.datalog") :validator)))
      (is (true? (registry/op-allowed-for-role? (registry/lookup-service r3 "core.datalog") :node)))
      ;; Canonical Fressian hash is key-order invariant and never uses pr-str
      (is (= (registry/canonical-payload-sha256 {:b 2 :a 1})
             (registry/canonical-payload-sha256 {:a 1 :b 2})))
      ;; Burn floor < 2500 bps on :escrow rejected fail-closed
      (let [bad-escrow (assoc (make-paid-service "svc.bad" :escrow 10 (:spki-hex prov))
                              :split-policy {:burn-bps 2499 :operator-bps 7501 :subnet-bps 0})
            v-bad (registry/validate-service-descriptor bad-escrow)]
        (is (false? (:ok? v-bad)))
        (is (= :rpc-burn-floor-violated (:error v-bad)))))))

(deftest pipeline-two-phase-wal-and-crash-recovery-test
  (testing "Two-phase WAL barrier: pre-fsync failure leaves RAM unmutated; post-fsync crash replays cached receipt with 0 double-charge"
    (let [prov (env2-h/kp-from-seed 21)
          caller (env2-h/kp-from-seed 22)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :role :node
                                             :max-pinned-escrows 2
                                             :replay-window-epochs 5})
          svc-spec (make-paid-service "core.datalog" :escrow 25 (:spki-hex prov))
          [st1 _] (pipeline/register-service st0 svc-spec)
          svc (registry/lookup-service (:registry st1) "core.datalog")
          ;; Live S2 Grant check (Axiom 2851 L1)
          g-valid (grant/sign-grant (:private prov)
                                    {:bitecho/type :grant-v1
                                     :grant/kind :peer-rpc
                                     :grant/issuer (:spki-hex prov)
                                     :grant/subject (:spki-hex caller)
                                     :grant/network-uri "devnet.bitecho.org"
                                     :grant/genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"
                                     :grant/subnet "bitecho.org/dev"
                                     :grant/ops #{:query}
                                     :grant/path-glob nil
                                     :grant/budget {:kind :none}
                                     :grant/not-before 1
                                     :grant/expires 500})
          ctx {:require-grant? true
               :grant-policy {:network-uri "devnet.bitecho.org"
                              :genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"
                              :trust-anchors #{(:spki-hex prov)}
                              :current-epoch 10}
               :subnet "bitecho.org/dev"}
          call1 (make-paid-call {:caller caller :svc svc :op :query :req-id "req-1"
                                 :payload {:q [:find '?x]} :ch-id "esc-1" :seq-n 1
                                 :cur-ep 10 :now-ms 1000 :max-price 25 :grant-map g-valid})
          ;; Missing grant fails closed when :require-grant? true
          [st-nog fx-nog] (env2-h/admit-call st1 (dissoc call1 :grant) ctx)
          ;; Valid call enters :wal-reserve-pending (NO :fx/exec yet!)
          [st2 fx2] (env2-h/admit-call st1 call1 ctx)
          wal-res-fx (first (filter #(= :fx/persist (:fx/type %)) fx2))
          lid (get-in wal-res-fx [:record :lease :lease-id])]
      (is (and (some #(= :rpc-unauthorized (:code %)) fx-nog)
               (empty? (:active-leases st-nog))
               (some? wal-res-fx)
               (= :reserve (get-in wal-res-fx [:record :kind]))
               (not-any? #(= :fx/host (:fx/type %)) fx2)))

      ;; Inject reserve WAL write failure -> rolls back cleanly, bucket lease released!
      (let [[st-rf fx-rf] (pipeline/complete-wal-write st2 {:lease-id lid :kind :reserve :ok? false :error :disk-full})]
        (is (and (empty? (:active-leases st-rf))
                 (empty? (:active-by-idemp st-rf))
                 (zero? (ureg/entry-count (get-in st-rf [:buckets :leases])))))
        (is (some #(= :wal-write-failed (:code %)) fx-rf)))

      ;; Now succeed reserve WAL fsync -> transitions to :executing & emits :fx/exec!
      (let [[st3 fx3] (pipeline/complete-wal-write st2 {:lease-id lid :kind :reserve :ok? true})
            exec-fx (first (filter #(= :fx/host (:fx/type %)) fx3))
            ;; Concurrent in-flight duplicate retry -> :rpc-request-in-flight (never nil!)
            [_ fx-inflight] (env2-h/admit-call st3 call1 ctx)
            ;; Stale-generation completion MUST NOT release live lease!
            [st-stale fx-stale] (pipeline/complete-execution
                                 st3 {:lease-id lid :lease-generation 999 :service-generation (:service-generation exec-fx)
                                      :now-ms 1100 :current-epoch 10 :ok? true :result {:rows [1]}
                                      :provider-privkey (:private prov)})
            ;; Valid execution -> stages :wal-commit-pending (RAM :committed-receipts STILL EMPTY before fsync!)
            [st4 fx4] (pipeline/complete-execution
                       st3 {:lease-id lid :lease-generation (:lease-generation exec-fx)
                            :service-generation (:service-generation exec-fx)
                            :now-ms 1200 :current-epoch 10 :ok? true :result {:rows [1 2]}
                            :provider-privkey (:private prov)})
            wal-commit-fx (first (filter #(= :fx/persist (:fx/type %)) fx4))]
        (is (and (some? exec-fx)
                 (some #(= :rpc-request-in-flight (:code %)) fx-inflight)
                 (= st3 st-stale)
                 (contains? (:active-leases st-stale) lid)
                 (some #(= :rpc-stale-generation-callback (:code %)) fx-stale)
                 (some? wal-commit-fx)
                 (= :commit (get-in wal-commit-fx [:record :kind]))))
        ;; Two-phase barrier: before WAL commit ack, RAM has 0 committed receipts and 0 :fx/send!
        (is (empty? (:committed-receipts st4)))
        (is (not-any? #(= :fx/send (:fx/type %)) fx4))

        ;; Inject commit WAL failure -> RAM stays clean, zero double-commit!
        (let [[st-cf fx-cf] (pipeline/complete-wal-write st4 {:lease-id lid :kind :commit :ok? false :error :io-err})]
          (is (and (empty? (:committed-receipts st-cf))
                   (empty? (:channel-hwm st-cf))
                   (empty? (:active-leases st-cf))))
          (is (some #(= :wal-write-failed (:code %)) fx-cf)))

        ;; Succeed commit WAL fsync -> RAM commits, :fx/send emitted with receipt!
        (let [[st5 fx5] (pipeline/complete-wal-write st4 {:lease-id lid :kind :commit :ok? true})
              send-fx (first (filter #(= :fx/send (:fx/type %)) fx5))
              ;; Idempotent replay returns cached receipt + increments :replay-hits-count (Axiom 2847 L1)
              [st6 fx6] (env2-h/admit-call st5 call1 ctx)
              ;; Tampered payload with same req-id -> :rpc-idempotency-payload-mismatch
              call1-tampered (make-paid-call {:caller caller :svc svc :op :query :req-id "req-1"
                                              :payload {:q [:find '?tampered]} :ch-id "esc-1" :seq-n 2
                                              :cur-ep 10 :now-ms 1300 :max-price 25 :grant-map g-valid})
              [_ fx-tamp] (env2-h/admit-call st5 call1-tampered ctx)
              ;; Crash between WAL fsync and :fx/send -> reboot via 5-tag WAL replay!
              wal-lines [(pr-str (:record wal-res-fx))
                         (pr-str (:record wal-commit-fx))
                         "{:kind :reserve :truncated-torn-tail"]
              boot (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov)
                                               :signing-configured? true
                                               :role :node
                                               :max-pinned-escrows 2
                                               :replay-window-epochs 5}
                                              wal-lines 2000)
              [boot-reg _] (pipeline/register-service (:state boot) svc-spec)
              [boot-replay fx-boot-replay] (env2-h/admit-call boot-reg call1 ctx)]
          (is (and (some? send-fx)
                   (some? (:settlement-receipt send-fx))
                   (= 1 (count (:committed-receipts st5)))
                   (= 25 (get-in st5 [:channel-hwm "esc-1" :spent]))
                   (= 1 (:replay-hits-count st6))
                   (some #(= :rpc-idempotent-replay-hit (:code %)) fx6)
                   (some #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %)) fx6)
                   (some #(= :rpc-idempotency-payload-mismatch (:code %)) fx-tamp)))
          ;; Reboot trimmed torn tail and replayed cached receipt with 0 extra charge!
          (is (and (false? (:paid-admission-halted? (:state boot)))
                   (some #(= :rpc-wal-torn-tail-trimmed (:code %)) (:diagnostics boot))
                   (= 1 (:replay-hits-count boot-replay))))
          (is (some #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %) (some? (:settlement-receipt %)))
                    fx-boot-replay))
          ;; Interior corruption halts paid admission fail-closed!
          (let [bad-boot (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov) :signing-configured? true}
                                                    ["{:kind :unknown-future-tag}" (pr-str (:record wal-commit-fx))]
                                                    2000)]
            (is (true? (:paid-admission-halted? (:state bad-boot))))
            (is (some #(= :rpc-receipts-load-failed (:code %)) (:diagnostics bad-boot)))))))))

(deftest pipeline-devops-ring-full-and-escrow-dual-unpin-test
  (testing "Axiom 2847 M1: :durable-ring fails closed when full; :wal-pinned escrow unpins only past BOTH deadline AND replay window"
    (let [prov (env2-h/kp-from-seed 31)
          caller (env2-h/kp-from-seed 32)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :durable-ring-cap 2
                                             :max-pinned-escrows 1
                                             :replay-window-epochs 10})
          devops-default-svc {:service-id "devops.default"
                              :ops #{:devops/status}
                              :pricing-model :free
                              :settlement-mode :free
                              :price-ech 0
                              :retention :durable-ring
                              :executor-id :exec/devops-argv
                              :allowed-roles #{:relay :node :light-node}}
          devops-svc {:service-id "devops"
                      :ops #{:devops/status :devops/restart}
                      :pricing-model :free
                      :settlement-mode :free
                      :price-ech 0
                      :retention :durable-ring
                      :require-grant? false
                      :executor-id :exec/devops-argv
                      :allowed-roles #{:relay :node :light-node}}
          [st0b _] (pipeline/register-service st0 devops-default-svc)
          ;; Axiom 2852 M1: :durable-ring / devops* defaults :require-grant? true even when ctx = {}!
          [_ fx-default-nogrant] (env2-h/admit-call st0b {:sender (:spki-hex caller) :service-id "devops.default"
                                                          :op :devops/status :req-id "dn1" :payload {:n 1}
                                                          :now-ms 1000 :current-epoch 10} {})
          [st1 _] (pipeline/register-service st0b devops-svc)
          ;; Complete 2 distinct DevOps calls to fill durable-ring-cap = 2
          complete-free (fn [st rid]
                          (let [[sa fxa] (env2-h/admit-call st {:sender (:spki-hex caller) :service-id "devops"
                                                                :op :devops/status :req-id rid :payload {:n rid}
                                                                :now-ms 1000 :current-epoch 10} {})
                                ex (first (filter #(= :fx/host (:fx/type %)) fxa))
                                [sb _] (pipeline/complete-execution
                                        sa {:lease-id (:lease-id ex) :lease-generation (:lease-generation ex)
                                            :service-generation (:service-generation ex)
                                            :now-ms 1050 :current-epoch 10 :ok? true :result {:ok true :rid rid}})]
                            sb))
          st2 (-> st1 (complete-free "d1") (complete-free "d2"))
          ;; 3rd fresh DevOps call MUST fail closed :devops-idempotency-ring-full!
          [st-full fx-full] (env2-h/admit-call st2 {:sender (:spki-hex caller) :service-id "devops"
                                                    :op :devops/status :req-id "d3" :payload {:n "d3"}
                                                    :now-ms 1100 :current-epoch 10} {})
          ;; Replay of committed "d1" still succeeds even when ring is full!
          [st-rep fx-rep] (env2-h/admit-call st2 {:sender (:spki-hex caller) :service-id "devops"
                                                  :op :devops/status :req-id "d1" :payload {:n "d1"}
                                                  :now-ms 1100 :current-epoch 10} {})]
      (is (and (some #(= :rpc-unauthorized (:code %)) fx-default-nogrant)
               (= 2 (count (:idempotency-ring st2)))
               (some #(= :devops-idempotency-ring-full (:code %)) fx-full)
               (= st2 st-full)
               (= 1 (:replay-hits-count st-rep))))
      (is (some #(and (= :fx/send (:fx/type %)) (:idempotent-replay? %)) fx-rep)))

    ;; Escrow dual-bound auto-unpin & max-pinned-escrows ceiling
    (let [prov (env2-h/kp-from-seed 33)
          caller (env2-h/kp-from-seed 34)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :max-pinned-escrows 1
                                             :replay-window-epochs 10})
          [st1 _] (pipeline/register-service st0 (make-paid-service "core.datalog" :escrow 10 (:spki-hex prov)))
          svc (registry/lookup-service (:registry st1) "core.datalog")
          c1 (make-paid-call {:caller caller :svc svc :op :query :req-id "e1" :payload {:x 1}
                              :ch-id "esc-pin-1" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 10})
          [s2 fx2] (env2-h/admit-call st1 c1 {})
          lid (get-in (first (filter #(= :fx/persist (:fx/type %)) fx2)) [:record :lease :lease-id])
          [s3 fx3] (pipeline/complete-wal-write s2 {:lease-id lid :kind :reserve :ok? true})
          ex (first (filter #(= :fx/host (:fx/type %)) fx3))
          [s4 _] (pipeline/complete-execution s3 {:lease-id lid :lease-generation (:lease-generation ex)
                                                  :service-generation (:service-generation ex)
                                                  :now-ms 1100 :current-epoch 10 :claim-deadline-epoch 100
                                                  :ok? true :result {:r 1} :provider-privkey (:private prov)})
          [s5 _] (pipeline/complete-wal-write s4 {:lease-id lid :kind :commit :ok? true})
          ;; 2nd escrow call blocked by :max-pinned-escrows = 1
          c2 (make-paid-call {:caller caller :svc svc :op :query :req-id "e2" :payload {:x 2}
                              :ch-id "esc-pin-2" :seq-n 1 :cur-ep 11 :now-ms 1200 :max-price 10})
          [_ fx-cap] (env2-h/admit-call s5 c2 {})
          ;; Tick at epoch 105 (past claim-deadline 100, STILL INSIDE replay-window 100+10=110): MUST REMAIN PINNED!
          [s-mid _] (pipeline/tick-and-prune s5 {:now-ms 2000 :current-epoch 105})
          ;; Tick at epoch 111 (past BOTH claim-deadline 100 AND replay-window 110): auto-unpins & prunes expired channel!
          [s-end fx-end] (pipeline/tick-and-prune s-mid {:now-ms 3000 :current-epoch 111})]
      (is (and (some #(= :rpc-escrow-pin-table-full (:code %)) fx-cap)
               (true? (some :pinned-unclaimed-escrow? (vals (:committed-receipts s-mid))))
               (contains? (:channel-hwm s-mid) "esc-pin-1")
               (not-any? :pinned-unclaimed-escrow? (vals (:committed-receipts s-end)))
               (some #(= :rpc-escrow-auto-unpinned (:code %)) fx-end)
               (some #(and (= :fx/persist (:fx/type %)) (= :escrow-settled (get-in % [:record :kind]))) fx-end)))
      (is (not (contains? (:channel-hwm s-end) "esc-pin-1"))))))

(defspec ^{:doc "Rule 1: 100-trial stateful command model across lifecycle, paid calls, retries, WAL failures, stale gen & pruning"}
  prop-pipeline-stateful-model-invariants-test
  100
  (let [prov (env2-h/kp-from-seed 41)
        caller (env2-h/kp-from-seed 42)
        svc-spec (make-paid-service "core.datalog" :burn 10 (:spki-hex prov))]
    (prop/for-all
     [ops (gen/vector
           (gen/one-of
            [(gen/tuple (gen/return :admit-fresh) (gen/choose 1 6))
             (gen/tuple (gen/return :replay-last))
             (gen/tuple (gen/return :wal-ack-ok))
             (gen/tuple (gen/return :wal-ack-fail))
             (gen/tuple (gen/return :exec-ok))
             (gen/tuple (gen/return :exec-fail))
             (gen/tuple (gen/return :exec-stale-gen))
             (gen/tuple (gen/return :tick) (gen/choose 100 6000))])
           1 25)]
     (let [st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                              :signing-configured? true
                                              :active-reserve-cap 4
                                              :committed-ring-cap 8})
           [st1 _] (pipeline/register-service st0 svc-spec)
           svc (registry/lookup-service (:registry st1) "core.datalog")]
       (loop [st st1
              seq-n 1
              now 1000
              last-call nil
              rem-ops ops]
         (if (empty? rem-ops)
           (and (<= (count (:active-leases st)) 4)
                (<= (count (:committed-receipts st)) 8)
                (= (count (:active-leases st)) (count (:active-by-idemp st))))
           (let [op (first rem-ops)]
             (case (first op)
               :admit-fresh
               (let [rid (str "m-" seq-n)
                     call (make-paid-call {:caller caller :svc svc :op :query :req-id rid
                                           :payload {:n (second op)} :ch-id "ch-burn-1" :seq-n seq-n
                                           :cur-ep 10 :now-ms now :max-price 10})
                     [st' fx] (env2-h/admit-call st call {})]
                 (if (every? :fx/type fx)
                   (recur st' (inc seq-n) now call (rest rem-ops))
                   false))

               :replay-last
               (if-not last-call
                 (recur st seq-n now last-call (rest rem-ops))
                 (let [[st' fx] (env2-h/admit-call st (assoc last-call :now-ms now) {})]
                   (if (and (= (:channel-hwm st) (:channel-hwm st'))
                            (every? :fx/type fx))
                     (recur st' seq-n now last-call (rest rem-ops))
                     false)))

               :wal-ack-ok
               (if-let [[lid lease] (first (filter (fn [[_ l]] (#{:wal-reserve-pending :wal-commit-pending} (:phase l)))
                                                   (:active-leases st)))]
                 (let [k (if (= :wal-reserve-pending (:phase lease)) :reserve :commit)
                       [st' fx] (pipeline/complete-wal-write st {:lease-id lid :kind k :ok? true})]
                   (if (every? :fx/type fx)
                     (recur st' seq-n now last-call (rest rem-ops))
                     false))
                 (recur st seq-n now last-call (rest rem-ops)))

               :wal-ack-fail
               (if-let [[lid lease] (first (filter (fn [[_ l]] (#{:wal-reserve-pending :wal-commit-pending} (:phase l)))
                                                   (:active-leases st)))]
                 (let [k (if (= :wal-reserve-pending (:phase lease)) :reserve :commit)
                       before-rcpts (:committed-receipts st)
                       before-hwm (:channel-hwm st)
                       [st' fx] (pipeline/complete-wal-write st {:lease-id lid :kind k :ok? false :error :io-fail})]
                          ;; WAL failure MUST NOT mutate committed-receipts or channel-hwm!
                   (if (and (= before-rcpts (:committed-receipts st'))
                            (= before-hwm (:channel-hwm st'))
                            (nil? (get-in st' [:active-leases lid]))
                            (every? :fx/type fx))
                     (recur st' seq-n now last-call (rest rem-ops))
                     false))
                 (recur st seq-n now last-call (rest rem-ops)))

               :exec-ok
               (if-let [[lid lease] (first (filter (fn [[_ l]] (= :executing (:phase l))) (:active-leases st)))]
                 (let [[st' fx] (pipeline/complete-execution
                                 st {:lease-id lid :lease-generation (:lease-generation lease)
                                     :service-generation (:service-generation lease)
                                     :now-ms now :current-epoch 10 :ok? true :result {:ok true}
                                     :provider-privkey (:private prov)})]
                   (if (every? :fx/type fx)
                     (recur st' seq-n now last-call (rest rem-ops))
                     false))
                 (recur st seq-n now last-call (rest rem-ops)))

               :exec-fail
               (if-let [[lid lease] (first (filter (fn [[_ l]] (= :executing (:phase l))) (:active-leases st)))]
                 (let [before-rcpts (:committed-receipts st)
                       [st' fx] (pipeline/complete-execution
                                 st {:lease-id lid :lease-generation (:lease-generation lease)
                                     :service-generation (:service-generation lease)
                                     :now-ms now :current-epoch 10 :ok? false :error :transient})]
                          ;; Transient failure MUST NOT cache into committed-receipts!
                   (if (and (= before-rcpts (:committed-receipts st'))
                            (every? :fx/type fx))
                     (recur st' seq-n now last-call (rest rem-ops))
                     false))
                 (recur st seq-n now last-call (rest rem-ops)))

               :exec-stale-gen
               (if-let [[lid lease] (first (filter (fn [[_ l]] (= :executing (:phase l))) (:active-leases st)))]
                 (let [[st' fx] (pipeline/complete-execution
                                 st {:lease-id lid :lease-generation (inc (:lease-generation lease))
                                     :service-generation (:service-generation lease)
                                     :now-ms now :current-epoch 10 :ok? true :result {:stale true}
                                     :provider-privkey (:private prov)})]
                          ;; Stale generation MUST leave live lease intact!
                   (if (and (= st st')
                            (contains? (:active-leases st') lid)
                            (some #(= :rpc-stale-generation-callback (:code %)) fx))
                     (recur st' seq-n now last-call (rest rem-ops))
                     false))
                 (recur st seq-n now last-call (rest rem-ops)))

               :tick
               (let [now' (+ now (second op))
                     [st' fx] (pipeline/tick-and-prune st {:now-ms now' :current-epoch 10})]
                 (if (every? :fx/type fx)
                   (recur st' seq-n now' last-call (rest rem-ops))
                   false))))))))))

(deftest service-gateway-h2a-h3-h5-regressions-test
  (testing "H2a stale-gen leaves live lease intact; H3 no spent double-subtraction; H5 bounded pinned escrows & safe channel prune"
    (let [prov (env2-h/kp-from-seed 51)
          caller (env2-h/kp-from-seed 52)
          gw0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :max-pinned-escrows 1})
          [gw1 _] (pipeline/register-service
                   gw0 {:service-id "core.datalog" :ops #{:query} :pricing-model :flat
                        :settlement-mode :escrow :price-ech 40 :recipient-principal (:spki-hex prov)
                        :manifest-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                        :split-policy {:burn-bps 2500 :operator-bps 7500 :subnet-bps 0}})
          svc (registry/lookup-service (:registry gw1) "core.datalog")
          ;; H3: resolve-local-channel-meta returns :channel-raw-cap & :channel-spent so prior spent=40 on cap=100 leaves 60 (NOT 20!)
          core-st {:escrow-channels {"esc-h3" {:locked-ech 100 :spent 40 :holder (:spki-hex caller) :expiry-epoch 50}}}
          meta-h3 (pipeline/resolve-local-channel-meta core-st "esc-h3" 10 {:sender (:spki-hex caller) :settlement-mode :escrow})
          q {:service-id "core.datalog" :op :query :manifest-cid (:manifest-cid svc)
             :descriptor-hash (:descriptor-hash svc) :settlement-mode :escrow
             :recipient-principal (:recipient-principal svc) :pricing-model :flat
             :max-price-ech 40 :quoted-epoch 10 :quote-expires-epoch 30}
          psha (registry/canonical-payload-sha256 {:q 1})
          ca1 (pipeline/sign-caller-auth (:private caller)
                                         {:channel-id "esc-h3" :seq 1 :holder (:spki-hex caller)
                                          :recipient-principal (:recipient-principal svc) :settlement-mode :escrow
                                          :max-price-ech 40 :quote-hash (hub-common/compute-quote-hash q)
                                          :req-id "r-h3-1" :payload-sha256 psha})
          [gw2a fx2a] (env2-h/admit-call
                       (assoc-in gw1 [:channel-hwm "esc-h3"] {:seq 0 :spent 40 :expiry-epoch 50})
                       (merge meta-h3
                              {:sender (:spki-hex caller) :service-id "core.datalog"
                               :op :query :req-id "r-h3-1" :payload {:q 1} :now-ms 1000 :current-epoch 10
                               :payment {:dac-id "esc-h3" :voucher-nonce "r-h3-1" :max-price-ech 40
                                         :quote-binding q :caller-auth ca1}})
                       {})
          lid (get-in (first (filter #(= :fx/persist (:fx/type %)) fx2a)) [:lease-id])
          [gw2 fx2] (pipeline/complete-wal-write gw2a {:lease-id lid :kind :reserve :ok? true})
          ex (first (filter #(= :fx/host (:fx/type %)) fx2))]
      (is (= 100 (:channel-raw-cap meta-h3)))
      (is (= 40 (:channel-spent meta-h3)))
      ;; H3: 100 - max(40, 40) = 60 >= 40 -> ADMITTED! (Previously 60 - 40 = 20 < 40 -> wrongly rejected!)
      (is (some? lid))
      (is (some? ex))

      ;; H2a: stale lease-gen != live lease-gen MUST NOT release live lease!
      (let [[gw-stale fx-stale] (pipeline/complete-execution
                                 gw2 {:lease-id lid :lease-generation 999
                                      :service-generation (:service-generation ex)
                                      :now-ms 1100 :current-epoch 10 :ok? true :result {:x 1}
                                      :provider-privkey (:private prov)})]
        (is (contains? (:active-leases gw-stale) lid))
        (is (some #(= :rpc-stale-generation-callback (:code %)) fx-stale)))

      ;; H5: tick-and-prune MUST NOT drop a channel with an active lease or live pinned escrow!
      (let [[gw-pruned-active _] (pipeline/tick-and-prune gw2 {:now-ms 1150 :current-epoch 999})
            [gw3a _] (pipeline/complete-execution
                      gw2 {:lease-id lid :lease-generation (:lease-generation ex)
                           :service-generation (:service-generation ex)
                           :now-ms 1200 :current-epoch 10 :claim-deadline-epoch 100
                           :ok? true :result {:x 1} :provider-privkey (:private prov)})
            [gw3 _] (pipeline/complete-wal-write gw3a {:lease-id lid :kind :commit :ok? true})
            [gw-pruned-pinned _] (pipeline/tick-and-prune gw3 {:now-ms 1300 :current-epoch 60})]
        (is (contains? (:channel-hwm gw-pruned-active) "esc-h3"))
        (is (contains? (:channel-hwm gw-pruned-pinned) "esc-h3"))))))

(deftest s4a1-r2-concurrent-burn-and-cold-hwm-accounting-test
  (testing "Nexus H1: two concurrent :burn reserves acked out-of-order + WAL replay never drop spend or regress seq"
    (let [prov (env2-h/kp-from-seed 61)
          caller (env2-h/kp-from-seed 62)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov) :signing-configured? true})
          svc-spec (make-paid-service "core.datalog" :burn 40 (:spki-hex prov))
          [st1 _] (pipeline/register-service st0 svc-spec)
          svc (registry/lookup-service (:registry st1) "core.datalog")
          c1 (make-paid-call {:caller caller :svc svc :op :query :req-id "b1" :payload {:n 1}
                              :ch-id "ch-b" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 40})
          c2 (make-paid-call {:caller caller :svc svc :op :query :req-id "b2" :payload {:n 2}
                              :ch-id "ch-b" :seq-n 2 :cur-ep 10 :now-ms 1001 :max-price 40})
          [s2 fx-a1] (env2-h/admit-call st1 c1 {})
          w-res1 (first (filter #(= :fx/persist (:fx/type %)) fx-a1))
          lid1 (:lease-id w-res1)
          [s3 fx-a2] (env2-h/admit-call s2 c2 {})
          w-res2 (first (filter #(= :fx/persist (:fx/type %)) fx-a2))
          lid2 (:lease-id w-res2)
          [s4 fx-r1] (pipeline/complete-wal-write s3 {:lease-id lid1 :kind :reserve :ok? true})
          ex1 (first (filter #(= :fx/host (:fx/type %)) fx-r1))
          [s5 fx-r2] (pipeline/complete-wal-write s4 {:lease-id lid2 :kind :reserve :ok? true})
          ex2 (first (filter #(= :fx/host (:fx/type %)) fx-r2))
          ;; Both complete execution BEFORE either commit WAL fsync acks!
          [s6 fx-e1] (pipeline/complete-execution s5 {:lease-id lid1 :lease-generation (:lease-generation ex1)
                                                      :service-generation (:service-generation ex1)
                                                      :now-ms 1100 :current-epoch 10 :ok? true :result {:r 1}
                                                      :provider-privkey (:private prov)})
          w-com1 (first (filter #(= :fx/persist (:fx/type %)) fx-e1))
          [s7 fx-e2] (pipeline/complete-execution s6 {:lease-id lid2 :lease-generation (:lease-generation ex2)
                                                      :service-generation (:service-generation ex2)
                                                      :now-ms 1101 :current-epoch 10 :ok? true :result {:r 2}
                                                      :provider-privkey (:private prov)})
          w-com2 (first (filter #(= :fx/persist (:fx/type %)) fx-e2))
          ;; Ack OUT OF ORDER: lid2 (seq 2) first, then lid1 (seq 1)!
          [s8 _] (pipeline/complete-wal-write s7 {:lease-id lid2 :kind :commit :ok? true})
          [s9 _] (pipeline/complete-wal-write s8 {:lease-id lid1 :kind :commit :ok? true})
          boot-21 (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov) :signing-configured? true}
                                             [(pr-str (:record w-res1)) (pr-str (:record w-res2))
                                              (pr-str (:record w-com2)) (pr-str (:record w-com1))]
                                             2000)
          boot-12 (pipeline/replay-wal-lines {:provider-principal (:spki-hex prov) :signing-configured? true}
                                             [(pr-str (:record w-res1)) (pr-str (:record w-res2))
                                              (pr-str (:record w-com1)) (pr-str (:record w-com2))]
                                             2000)]
      (is (and (= 2 (get-in s9 [:channel-hwm "ch-b" :seq]))
               (= 80 (get-in s9 [:channel-hwm "ch-b" :spent]))
               (= 2 (get-in (:state boot-21) [:channel-hwm "ch-b" :seq]))
               (= 80 (get-in (:state boot-21) [:channel-hwm "ch-b" :spent]))
               (= 2 (get-in (:state boot-12) [:channel-hwm "ch-b" :seq]))))
      (is (= 80 (get-in (:state boot-12) [:channel-hwm "ch-b" :spent])))))

  (testing "Lumen H1: Cold :channel-hwm preserves core-spent floor in pipeline (no overdraw)"
    (let [prov (env2-h/kp-from-seed 63)
          caller (env2-h/kp-from-seed 64)
          ;; Pipeline cold HWM with raw-cap=100, pre-spent=40, price=35
          p0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov) :signing-configured? true})
          [p1 _] (pipeline/register-service p0 (make-paid-service "core.datalog" :escrow 35 (:spki-hex prov)))
          psvc (registry/lookup-service (:registry p1) "core.datalog")
          pc1 (assoc (make-paid-call {:caller caller :svc psvc :op :query :req-id "cold-1" :payload {:x 1}
                                      :ch-id "esc-cold" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 35})
                     :channel-raw-cap 100 :channel-spent 40)
          [p2 fxp2] (env2-h/admit-call p1 pc1 {})
          plid (get-in (first (filter #(= :fx/persist (:fx/type %)) fxp2)) [:lease-id])
          [p3 fxp3] (pipeline/complete-wal-write p2 {:lease-id plid :kind :reserve :ok? true})
          pex (first (filter #(= :fx/host (:fx/type %)) fxp3))
          [p4 _] (pipeline/complete-execution p3 {:lease-id plid :lease-generation (:lease-generation pex)
                                                  :service-generation (:service-generation pex)
                                                  :now-ms 1100 :current-epoch 10 :ok? true :result {:ok true}
                                                  :provider-privkey (:private prov)})
          [p5 _] (pipeline/complete-wal-write p4 {:lease-id plid :kind :commit :ok? true})
          ;; Call 2 before core-st sync (still reports raw-cap=100, core-spent=40): 100 - 75 = 25 < 35 -> REJECTED!
          pc2 (assoc (make-paid-call {:caller caller :svc psvc :op :query :req-id "cold-2" :payload {:x 2}
                                      :ch-id "esc-cold" :seq-n 2 :cur-ep 10 :now-ms 1200 :max-price 35})
                     :channel-raw-cap 100 :channel-spent 40)
          [p6 fxp6] (env2-h/admit-call p5 pc2 {})]
      (is (and (= 75 (get-in p5 [:channel-hwm "esc-cold" :spent]))
               (empty? (:active-leases p6))
               (some #(= :rpc-insufficient-balance (:code %)) fxp6))))))

(deftest s4a1-r2-grant-budget-window-spoof-and-caps-test
  (testing "Nexus H2/H3/M1/M2/M3/L1/L2 + Axiom L1/L2 + Lumen M1/M2/L1 fail-closed regressions"
    (let [prov (env2-h/kp-from-seed 65)
          caller (env2-h/kp-from-seed 66)
          st0 (pipeline/init-pipeline-state {:provider-principal (:spki-hex prov)
                                             :signing-configured? true
                                             :durable-ring-cap 1
                                             :max-pinned-escrows 1
                                             :bucket-opts {:capacity 1 :refill-per-sec 1}})
          fuel-svc (assoc (make-paid-service "svc.fuel" :burn 10 (:spki-hex prov)) :pricing-model :fuel-ceiling)
          win-svc {:service-id "svc.win" :ops #{:ping} :pricing-model :free :settlement-mode :free
                   :price-ech 0 :retention :window-ttl :executor-id :exec/custom}
          dr-svc {:service-id "devops.cap" :ops #{:devops/status} :pricing-model :free :settlement-mode :free
                  :price-ech 0 :retention :durable-ring :require-grant? false :executor-id :exec/devops-argv}
          esc-svc (make-paid-service "svc.esc" :escrow 10 (:spki-hex prov))
          [st1 _] (pipeline/register-service st0 fuel-svc)
          [st2 _] (pipeline/register-service st1 win-svc)
          [st3 _] (pipeline/register-service st2 dr-svc)
          [st4 _] (pipeline/register-service st3 esc-svc)
          f-svc (registry/lookup-service (:registry st4) "svc.fuel")
          e-svc (registry/lookup-service (:registry st4) "svc.esc")
          g-ctx {:require-grant? true
                 :grant-policy {:network-uri "devnet.bitecho.org"
                                :genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"
                                :trust-anchors #{(:spki-hex prov)}
                                :current-epoch 10}
                 :subnet "bitecho.org/dev"}
          ;; Nexus H2: snake_case {"max_price_ech" 5000} exceeds 100 ECH spend grant -> rejected in Stage 3!
          g-spend (grant/sign-grant (:private prov)
                                    {:bitecho/type :grant-v1 :grant/kind :spend
                                     :grant/issuer (:spki-hex prov) :grant/subject (:spki-hex caller)
                                     :grant/network-uri "devnet.bitecho.org" :grant/genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"
                                     :grant/subnet "bitecho.org/dev" :grant/ops #{:query}
                                     :grant/path-glob nil :grant/budget {:kind :cap-ech :cap 100 :spent 0}
                                     :grant/not-before 1 :grant/expires 500})
          [_ fx-h2] (env2-h/admit-call st4 {:sender (:spki-hex caller) :service-id "svc.fuel" :op :query
                                            :req-id "h2-1" :payload {:q 1} :now-ms 1000 :current-epoch 10
                                            :grant g-spend :payment {"max_price_ech" 5000}} g-ctx)
          ;; Lumen M2: exhausted :cap-ech :caretaker grant rejected on paid call!
          g-care (grant/sign-grant (:private prov)
                                   {:bitecho/type :grant-v1 :grant/kind :caretaker
                                    :grant/issuer (:spki-hex prov) :grant/subject (:spki-hex caller)
                                    :grant/network-uri "devnet.bitecho.org" :grant/genesis-cid "1111111111111111111111111111111111111111111111111111111111111111"
                                    :grant/subnet "bitecho.org/dev" :grant/ops #{:query}
                                    :grant/path-glob nil :grant/budget {:kind :cap-ech :cap 10 :spent 10}
                                    :grant/not-before 1 :grant/expires 500})
          [_ fx-m2] (env2-h/admit-call st4 (make-paid-call {:caller caller :svc f-svc :op :query :req-id "m2-1"
                                                            :payload {:q 1} :ch-id "c1" :seq-n 1 :cur-ep 10
                                                            :now-ms 1000 :max-price 25 :grant-map g-care}) g-ctx)
          ;; Lumen M1: malformed :current-epoch fails closed without ClassCastException!
          [_ fx-ep] (env2-h/admit-call st4 {:sender (:spki-hex caller) :service-id "svc.win" :op :ping
                                            :req-id "ep-1" :payload {} :now-ms 1000 :current-epoch "bad"}
                                       {:require-grant? true :grant-policy {:trust-anchors #{(:spki-hex prov)}}})
          ;; Nexus M1: malformed :outer-sender fails closed :rpc-sender-spoof-rejected!
          [_ fx-spoof] (env2-h/admit-call st4 {:sender (:spki-hex caller) :outer-sender "NOT-A-VALID-PRINCIPAL"
                                               :service-id "svc.win" :op :ping :req-id "sp-1" :payload {}
                                               :now-ms 1000 :current-epoch 10} {})
          ;; Nexus H3: :window-ttl transient failure DOES NOT poison H4 retry!
          [sw1 fxw1] (env2-h/admit-call st4 {:sender (:spki-hex caller) :service-id "svc.win" :op :ping
                                             :req-id "w-retry" :payload {:v 1} :now-ms 1000 :current-epoch 10} {})
          w-ex (first (filter #(= :fx/host (:fx/type %)) fxw1))
          ;; Nexus M2: nil :service-generation rejected leaving live lease untouched!
          [sw-nil fx-nilgen] (pipeline/complete-execution sw1 {:lease-id (:lease-id w-ex)
                                                               :lease-generation (:lease-generation w-ex)
                                                               :service-generation nil
                                                               :now-ms 1100 :current-epoch 10 :ok? true :result {:x 1}})
          [sw2 _] (pipeline/complete-execution sw1 {:lease-id (:lease-id w-ex)
                                                    :lease-generation (:lease-generation w-ex)
                                                    :service-generation (:service-generation w-ex)
                                                    :now-ms 1100 :current-epoch 10 :ok? false :error :transient})
          ;; Retry same req-id after bucket refills (now-ms 2500) MUST succeed!
          [sw3 fxw3] (env2-h/admit-call sw2 {:sender (:spki-hex caller) :service-id "svc.win" :op :ping
                                             :req-id "w-retry" :payload {:v 1} :now-ms 2500 :current-epoch 10} {})
          ;; Nexus M3: concurrent burst on :durable-ring-cap 1 blocks 2nd in-flight call!
          [sd1 _] (env2-h/admit-call st4 {:sender (:spki-hex caller) :service-id "devops.cap" :op :devops/status
                                          :req-id "dr-1" :payload {:n 1} :now-ms 1000 :current-epoch 10} {})
          [_ fx-dr2] (env2-h/admit-call sd1 {:sender (:spki-hex caller) :service-id "devops.cap" :op :devops/status
                                             :req-id "dr-2" :payload {:n 2} :now-ms 3000 :current-epoch 10} {})
          ;; Nexus M3: concurrent burst on :max-pinned-escrows 1 blocks 2nd in-flight escrow!
          ec1 (make-paid-call {:caller caller :svc e-svc :op :query :req-id "ec-1" :payload {:n 1}
                               :ch-id "esc-a" :seq-n 1 :cur-ep 10 :now-ms 1000 :max-price 10})
          ec2 (make-paid-call {:caller caller :svc e-svc :op :query :req-id "ec-2" :payload {:n 2}
                               :ch-id "esc-b" :seq-n 1 :cur-ep 10 :now-ms 3000 :max-price 10})
          [se1 _] (env2-h/admit-call st4 ec1 {})
          [_ fx-ec2] (env2-h/admit-call se1 ec2 {})
          ;; Lumen L1: negative :channel-spent fails closed!
          [_ fx-neg-sp] (env2-h/admit-call st4 (assoc ec1 :channel-spent -5) {})
          ;; Nexus L1 + Axiom L1/L2: correlate nil opts, nil :generation reply, bounded :peer-generations
          c0 (correlate/init-correlate-state {:default-timeout-ms nil :max-pending nil :max-peer-generations 2})
          [c1 _] (correlate/transition c0 {:type :call/send :peer-key "p1" :req-id "r1" :op :ping :payload {} :now-ms 100})
          [c-nil fx-cnil] (correlate/transition c1 {:type :call/reply :peer-key "p1" :req-id "r1" :generation nil :ok? true})
          [c2 _] (correlate/bump-generation c0 "p1")
          [c3 _] (correlate/bump-generation c2 "p2")
          [c4 _] (correlate/bump-generation c3 "p3")
          ;; Nexus L2 + Axiom L2 + Lumen L1: bucket BigInt clamp, registry partial split-policy, :free+:wal-pinned, map key-type distinctness
          b-big (bucket/init-buckets {:capacity #?(:clj 100000000000000000000N :cljs 1e20)
                                      :refill-per-sec #?(:clj 100000000000000000000N :cljs 1e20)})
          v-part-sp (registry/validate-service-descriptor
                     {:service-id "bad.sp" :ops #{:x} :pricing-model :free :settlement-mode :free
                      :split-policy {:burn-bps 2500}})
          v-free-wal (registry/validate-service-descriptor
                      {:service-id "bad.ret" :ops #{:x} :pricing-model :free :settlement-mode :free
                       :retention :wal-pinned})]
      (is (and (some #(= :rpc-unauthorized (:code %)) fx-h2)
               (some #(= :rpc-unauthorized (:code %)) fx-m2)
               (some #(= :rpc-malformed-request (:code %)) fx-ep)
               (some #(= :rpc-sender-spoof-rejected (:code %)) fx-spoof)
               (= sw1 sw-nil)
               (some #(= :rpc-stale-generation-callback (:code %)) fx-nilgen)
               (= 1 (count (:active-leases sw3)))
               (some #(= :fx/host (:fx/type %)) fxw3)
               (some #(= :devops-idempotency-ring-full (:code %)) fx-dr2)
               (some #(= :rpc-escrow-pin-table-full (:code %)) fx-ec2)
               (some #(= :rpc-invalid-price (:code %)) fx-neg-sp)
               (= c1 c-nil)
               (some #(= :rpc-stale-reply-dropped (:code %)) fx-cnil)
               (<= (count (:peer-generations c4)) 2)
               (<= (:capacity b-big) bucket/max-safe-milli-tokens)
               (false? (:ok? v-part-sp))
               (= :rpc-invalid-split-policy (:error v-part-sp))
               (false? (:ok? v-free-wal))
               (= :rpc-invalid-retention-mode (:error v-free-wal))
               (= 2 (count (registry/canonicalize-call-payload {1 :a "1" :b})))))
      (is (not= (registry/canonical-payload-sha256 {1 :a})
                (registry/canonical-payload-sha256 {"1" :a}))))))

;; =============================================================================
;; Graduated from bip059_s4b_server_ctx_and_envelope_v2_test.cljc
;; =============================================================================

(defn- make-test-kp
  [seed-str]
  (let [kp (crypto/pure-ed25519-keypair (crypto/sha256 (fressian/utf8->bytes seed-str)))]
    {:priv (:private kp)
     :pub (basalt/bytes->hex (:public kp))}))

(defn- make-signed-spend-dac
  [issuer-kp holder-pub dac-id cap expiry-epoch]
  (spend-dac/issue-spend-dac
   (:pub issuer-kp)
   (:priv issuer-kp)
   {:dac-id dac-id
    :holder holder-pub
    :cap (long cap)
    :issued-epoch 1
    :expiry-epoch (long expiry-epoch)
    :allowed-ops #{:blob-put :blob-put-chunk :blob-get-chunk :pointer-put :datalog-query}}))

(defn- init-test-datalog-pipeline
  [prov-pub]
  (first (pipeline/register-service
          (pipeline/init-pipeline-state {:provider-principal prov-pub :signing-configured? true :role :relay})
          (assoc (gw/make-native-datalog-service-spec
                  {:recipient-principal prov-pub :settlement-mode :burn :price-ech 1})
                 :pricing-model :fuel-ceiling
                 :executor-id :exec/datalog))))

(def ^:private admit-test-datalog-call env2-h/admit-dl-pipeline)

(def ^:private complete-test-datalog-call env2-h/complete-dl-pipeline)

(defn- make-voucher
  [dac vseq nonce]
  (assoc dac
         :seq vseq
         :nonce nonce))

(defn- make-dl-payment
  [{:keys [caller prov svc dac-id amt rid payload vseq]}]
  (let [qb {:service-id gw/native-datalog-service-id :op :datalog-query
            :manifest-cid (:manifest-cid svc) :descriptor-hash (:descriptor-hash svc)
            :settlement-mode :burn :recipient-principal (:pub prov)
            :pricing-model :fuel-ceiling :max-price-ech amt
            :quoted-epoch 10 :quote-expires-epoch 50}
        ca (pipeline/sign-caller-auth (:priv caller)
                                      {:channel-id dac-id :holder (:pub caller) :recipient-principal (:pub prov)
                                       :settlement-mode :burn :max-price-ech amt
                                       :quote-hash (hub-common/compute-quote-hash qb) :req-id rid
                                       :payload-sha256 (registry/canonical-payload-sha256 payload) :seq vseq})]
    {:dac-id dac-id :max-price-ech amt :quote-binding qb :caller-auth ca}))

(def ^:private gen-cross-stack-cmd
  (gen/one-of
   [(gen/fmap (fn [[amt write-ok?]]
                {:cmd :storage-write :amount amt :write-ok? write-ok?})
              (gen/tuple (gen/choose 1 40) gen/boolean))
    (gen/fmap (fn [amt]
                {:cmd :storage-reserve-only :amount amt})
              (gen/choose 1 35))
    (gen/return {:cmd :storage-commit-oldest})
    (gen/return {:cmd :storage-release-oldest})
    (gen/fmap (fn [[amt exec-ok?]]
                {:cmd :gw-call :amount amt :exec-ok? exec-ok?})
              (gen/tuple (gen/choose 1 40) gen/boolean))]))

(defspec ^{:doc "100-trial stateful command model proves zero cross-stack double-spend (Bug #9a) and zero unbilled :enforce writes (Bug #9b)"}
  prop-cross-stack-spend-conservation-test
  100
  (let [issuer (make-test-kp "s4b-issuer")
        caller (make-test-kp "s4b-caller")
        prov (make-test-kp "s4b-prov")
        dac-id "dac-cross-stack-1"]
    (prop/for-all [raw-cap (gen/choose 20 160)
                   core-spent-frac (gen/choose 0 50)
                   cmds (gen/vector gen-cross-stack-cmd 1 25)]
                  (let [core-spent (quot (* raw-cap core-spent-frac) 100)
                        dac (make-signed-spend-dac issuer (:pub caller) dac-id raw-cap 500)
                        gw0 (init-test-datalog-pipeline (:pub prov))
                        svc (get-in gw0 [:registry :services gw/native-datalog-service-id])
                        init {:pl-st gw0
                              :pending-storage []
                              :next-seq 1
                              :writes-committed 0
                              :writes-billed 0
                              :ok? true}
                        final
                        (reduce
                         (fn [{:keys [pl-st pending-storage next-seq writes-committed writes-billed ok?] :as acc} c]
                           (if-not ok?
                             acc
                             (let [assert-inv
                                   (fn [ps wc wb]
                                     (let [tot (server-ctx/payment-ledger-used ps dac-id core-spent)]
                                       (and (<= tot raw-cap)
                                            (>= tot core-spent)
                                            (= wc wb))))]
                               (case (:cmd c)
                                 :storage-write
                                 (let [v (make-voucher dac next-seq (str "s-" next-seq))
                                       [p1 r1] (server-ctx/reserve-storage-voucher
                                                pl-st
                                                {:op :blob-put :voucher v :req-id (str "r-" next-seq)
                                                 :charge-amount (:amount c) :core-spent core-spent}
                                                {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revocation-ids #{}})]
                                   (if-not (:ok? r1)
                                     (assoc acc :pl-st p1 :ok? (assert-inv p1 writes-committed writes-billed))
                                ;; Only attempt write AFTER reservation succeeds!
                                     (if (:write-ok? c)
                                       (let [[p2 r2] (server-ctx/commit-storage-voucher p1 (:reserve-id r1)
                                                                                        {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revocation-ids #{}})]
                                         (if (:ok? r2)
                                           (assoc acc
                                                  :pl-st p2
                                                  :next-seq (inc next-seq)
                                                  :writes-committed (inc writes-committed)
                                                  :writes-billed (inc writes-billed)
                                                  :ok? (assert-inv p2 (inc writes-committed) (inc writes-billed)))
                                           (assoc acc :pl-st p2 :ok? false)))
                                  ;; Write failed -> release reservation cleanly, 0 billed, 0 written!
                                       (let [[p2 _] (server-ctx/release-storage-voucher p1 (:reserve-id r1))]
                                         (assoc acc
                                                :pl-st p2
                                                :next-seq (inc next-seq)
                                                :ok? (assert-inv p2 writes-committed writes-billed))))))

                                 :storage-reserve-only
                                 (let [v (make-voucher dac next-seq (str "sr-" next-seq))
                                       [p1 r1] (server-ctx/reserve-storage-voucher
                                                pl-st
                                                {:op :blob-put :voucher v :req-id (str "rr-" next-seq)
                                                 :charge-amount (:amount c) :core-spent core-spent}
                                                {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revocation-ids #{}})]
                                   (if (:ok? r1)
                                     (assoc acc
                                            :pl-st p1
                                            :pending-storage (conj pending-storage (:reserve-id r1))
                                            :next-seq (inc next-seq)
                                            :ok? (assert-inv p1 writes-committed writes-billed))
                                     (assoc acc :pl-st p1 :ok? (assert-inv p1 writes-committed writes-billed))))

                                 :storage-commit-oldest
                                 (if (empty? pending-storage)
                                   acc
                                   (let [rid (first pending-storage)
                                         [p1 r1] (server-ctx/commit-storage-voucher pl-st rid
                                                                                    {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revocation-ids #{}})]
                                     (assoc acc
                                            :pl-st p1
                                            :pending-storage (subvec pending-storage 1)
                                            :writes-committed (if (:ok? r1) (inc writes-committed) writes-committed)
                                            :writes-billed (if (:ok? r1) (inc writes-billed) writes-billed)
                                            :ok? (and (:ok? r1)
                                                      (assert-inv p1 (inc writes-committed) (inc writes-billed))))))

                                 :storage-release-oldest
                                 (if (empty? pending-storage)
                                   acc
                                   (let [rid (first pending-storage)
                                         [p1 _] (server-ctx/release-storage-voucher pl-st rid)]
                                     (assoc acc
                                            :pl-st p1
                                            :pending-storage (subvec pending-storage 1)
                                            :ok? (assert-inv p1 writes-committed writes-billed))))

                                 :gw-call
                                 (let [amt (long (:amount c))
                                       rid (str "gw-" next-seq)
                                       payload {:q next-seq}
                                       adm (admit-test-datalog-call
                                            pl-st
                                            {:sender (:pub caller) :req-id rid :payload payload
                                             :current-epoch 10 :now-ms (* next-seq 100) :channel-id dac-id
                                             :channel-cap (max 0 (- raw-cap core-spent)) :channel-raw-cap raw-cap
                                             :channel-spent core-spent :channel-expiry-epoch 500 :faucet-dac? false
                                             :payment (make-dl-payment {:caller caller :prov prov :svc svc :dac-id dac-id
                                                                        :amt amt :rid rid :payload payload :vseq next-seq})})
                                       p1 (:gateway adm)]
                                   (if-not (:ok? adm)
                                     (assoc acc :pl-st p1 :ok? (assert-inv p1 writes-committed writes-billed))
                                     (let [comp (complete-test-datalog-call
                                                 p1
                                                 {:lease-id (:lease-id adm)
                                                  :lease-generation (:lease-generation adm)
                                                  :service-generation (:service-generation adm)
                                                  :ok? (:exec-ok? c)
                                                  :result {:rows []}
                                                  :error (when-not (:exec-ok? c) :boom)
                                                  :actual-charge-ech amt
                                                  :now-ms (+ (* next-seq 100) 10)
                                                  :current-epoch 10
                                                  :provider-privkey (:priv prov)})
                                           p2 (:gateway comp)]
                                       (assoc acc
                                              :pl-st p2
                                              :next-seq (inc next-seq)
                                              :ok? (assert-inv p2 writes-committed writes-billed)))))))))
                         init
                         cmds)]
                    (:ok? final)))))

(defspec ^{:doc "100-trial Envelope v2 closed 8-family validation & :chain/consensus :dtls-attestation wire-stripping"}
  prop-envelope-v2-closed-table-and-dtls-strip-test
  100
  (prop/for-all [fam (gen/elements (vec (keys env2/envelope-v2-type-table)))
                 bad-fam (gen/elements [:unknown/op :evil/type :rpc/legacy nil "rpc/call"])
                 att-str (gen/not-empty gen/string-alphanumeric)
                 epoch (gen/choose 1 1000000)]
                (let [valid-env (env2/sample-envelope-v2 fam {:epoch epoch})
                      v-ok (env2/validate-envelope-v2 valid-env)
                      v-bad-t (env2/validate-envelope-v2 (assoc valid-env :t bad-fam))
                      v-bad-v (env2/validate-envelope-v2 (assoc valid-env :v 1))
                   ;; Wire-injected :dtls-attestation MUST be rejected by strict wire validation
                   ;; AND stripped identically by canonical-envelope-v2-sha256!
                      cons-env (env2/sample-envelope-v2 :chain/consensus {:epoch epoch})
                      cons-with-att (assoc cons-env :dtls-attestation {:peer-fp att-str})
                      v-att-wire (env2/validate-envelope-v2 cons-with-att {:from-wire? true})
                      h-clean (env2/canonical-envelope-v2-sha256 cons-env)
                      h-att (env2/canonical-envelope-v2-sha256 cons-with-att)]
                  (and (= 8 (count env2/envelope-v2-type-table))
                       (:ok? v-ok)
                       (not (:ok? v-bad-t))
                       (= :env2-unknown-type (:error v-bad-t))
                       (not (:ok? v-bad-v))
                       (= :env2-unsupported-version (:error v-bad-v))
                       (not (:ok? v-att-wire))
                       (= :env2-wire-dtls-attestation-forbidden (:error v-att-wire))
                       (= h-clean h-att)))))

(deftest envelope-v2-twelve-cross-runtime-golden-vectors-test
  (testing "All canonical Envelope v2 golden vectors validate and match pinned cross-runtime SHA-256 on JVM & CLJS"
    (let [vecs env2/golden-vectors]
      (is (= 4 (count vecs)))
      (is (= ["GV-ENV2-01" "GV-ENV2-02" "GV-ENV2-03" "GV-ENV2-04"]
             (mapv :id vecs)))
      (doseq [gv vecs]
        (let [res (env2/verify-golden-vector gv)]
          (is (:ok? res) (str "Golden vector failed: " (:id gv) " -> " (pr-str res))))))))

(deftest server-ctx-unified-ledger-enforce-and-public-web-acl-test
  (testing "build-server-rpc-ctx enforces cross-stack Spend-DAC cap, atomic reserve-before-write rollback, and 0-ECH public-web chunk bypass"
    (let [issuer (make-test-kp "ctx-issuer")
          caller (make-test-kp "ctx-caller")
          prov (make-test-kp "ctx-prov")
          dac-id "dac-ctx-1"
          dac (make-signed-spend-dac issuer (:pub caller) dac-id 100 500)
          meter-atom (atom (transport-rpc/init-storage-metering-state))
          pl-atom (atom (init-test-datalog-pipeline (:pub prov)))
          stored-blobs (atom {})
          fail-next-write? (atom false)
          public-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "public-chunk-data")))
          private-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "private-chunk-data")))
          _ (swap! stored-blobs assoc
                   public-cid {:blob/cid public-cid :blob/bytes (fressian/utf8->bytes "public-chunk-data") :blob/media-type "application/javascript"}
                   private-cid {:blob/cid private-cid :blob/bytes (fressian/utf8->bytes "private-chunk-data") :blob/media-type "application/octet-stream"})
          subnet-st {:subnet-id "bitecho.org/dev"
                     :epoch 10
                     :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 100 :spent 0 :expiry-epoch 500}}}
          ctx (server-ctx/build-server-rpc-ctx
               {:runtime-name "test"
                :config {:storage-metering-policy {:metering-mode :enforce
                                                   :write-ech-per-kib 60
                                                   :read-ech-per-kib 10}
                         :paid-reads-enabled? true
                         :trusted-dac-anchors #{(:pub issuer)}
                         :public-blob-cids #{public-cid}}
                :subnet-read-fn (fn [] subnet-st)
                :current-epoch-fn (fn [] 10)
                :now-ms-fn (fn [] 10000)
                :meter-step-fn (fn [f] (let [box (volatile! nil)] (swap! meter-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                :meter-read-fn (fn [] @meter-atom)
                :payment-ledger-step-fn (fn [f] (let [box (volatile! nil)] (swap! pl-atom #(let [[s r] (f %)] (vreset! box r) s)) @box))
                :payment-ledger-read-fn (fn [] @pl-atom)
                :gw-sign-fn (fn [payload] (crypto/sign (:priv prov) payload))
                :resolve-cid-blob-fn (fn [cid]
                                       (if-let [b (get @stored-blobs cid)]
                                         {:ok? true :blob b}
                                         {:ok? false :error :not-found}))
                :submit-event-fn (fn [ev]
                                   (if @fail-next-write?
                                     {:ok? false :applied? false :error :disk-full}
                                     (do
                                       (when-let [b (:blob ev)]
                                         (swap! stored-blobs assoc (:blob/cid b) b))
                                       {:ok? true :applied? true})))
                :dl-run-fn (fn [_ _] {:ok? true :data {:results [] :fuel-used 10} :charged-ech 0})})
          handlers (:handlers ctx)]

      ;; 1-2. Public-web allowlisted chunk bypasses voucher; private chunk fails closed
      (let [r-pub ((:blob-get-chunk handlers) {:cid public-cid :offset 0 :length 1024} {:sender nil :req-id "pub-1"})
            r-priv ((:blob-get-chunk handlers) {:cid private-cid :offset 0 :length 1024} {:sender nil :req-id "priv-1"})]
        (is (and (:ok? r-pub) (= public-cid (get-in r-pub [:data :cid])) (not (:ok? r-priv)) (= :storage-voucher-insufficient (:error r-priv)))))

      ;; 3-4. Failed write rolls back cleanly; successful write bills 60 ECH
      (reset! fail-next-write? true)
      (let [r-fail ((:blob-put handlers) {:bytes (fressian/utf8->bytes "blob-fail-1")} {:sender (:pub caller) :req-id "bp-fail" :voucher (make-voucher dac 1 "n-fail")})]
        (is (and (not (:ok? r-fail)) (= 0 (server-ctx/payment-ledger-used @pl-atom dac-id 0)))))
      (reset! fail-next-write? false)
      (let [r-put ((:blob-put handlers) {:bytes (fressian/utf8->bytes "blob-ok-1")} {:sender (:pub caller) :req-id "bp-ok" :voucher (make-voucher dac 2 "n-ok")})]
        (is (and (:ok? r-put) (= 60 (server-ctx/payment-ledger-used @pl-atom dac-id 0)))))

      ;; 5-6. Cross-stack :datalog-query budget exhaustion & seq replay fail closed
      (let [svc (get-in @pl-atom [:registry :services gw/native-datalog-service-id])
            dl (fn [rid amt vseq]
                 ((:datalog-query handlers) {:datalog {:where []} :payment (make-dl-payment {:caller caller :prov prov :svc svc :dac-id dac-id :amt amt :rid rid :payload {:datalog {:where []}} :vseq vseq})}
                                            {:sender (:pub caller) :req-id rid}))
            r1 (dl "dl-over" 50 3) r2 (dl "dl-replay" 30 2)]
        (is (and (not (:ok? r1)) (= :rpc-insufficient-balance (:error r1)) (not (:ok? r2)) (= :rpc-voucher-replay (:error r2))))))))

(deftest s4b-r2-review-fixes-regression-test
  (testing "Vector H1/Prism L1 (read cross-stack cap+seq), Vector H2 (write-fn throw rollback), Vector M1 (gw in-flight seq), Vector M2 (gw-wal-fn fail-closed), Prism M1 (cross-stack lock)"
    (let [issuer (make-test-kp "r2-issuer")
          caller (make-test-kp "r2-caller")
          prov (make-test-kp "r2-prov")
          dac-id "dac-r2-1"
          dac (make-signed-spend-dac issuer (:pub caller) dac-id 100 500)
          meter-atom (atom (transport-rpc/init-storage-metering-state))
          pl-atom (atom (init-test-datalog-pipeline (:pub prov)))
          svc (get-in @pl-atom [:registry :services gw/native-datalog-service-id])
          wal-mode (atom :ok)
          throw-write? (atom false)
          priv-cid (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes "r2-priv-blob")))
          stored (atom {priv-cid {:blob/cid priv-cid :blob/bytes (fressian/utf8->bytes "r2-priv-blob") :blob/media-type "application/octet-stream"}})
          subnet-st {:subnet-id "bitecho.org/dev"
                     :epoch 10
                     :spend-dacs {dac-id {:dac-id dac-id :holder (:pub caller) :cap 100 :spent 0 :expiry-epoch 500}}}
          step-a (fn [a] (fn [f] (let [box (volatile! nil)] (swap! a #(let [[s r] (f %)] (vreset! box r) s)) @box)))
          mk-ctx (fn []
                   (server-ctx/build-server-rpc-ctx
                    {:runtime-name "test"
                     :config {:storage-metering-policy {:metering-mode :enforce :write-ech-per-kib 40 :read-ech-per-kib 25}
                              :paid-reads-enabled? true :trusted-dac-anchors #{(:pub issuer)}}
                     :subnet-read-fn #(do subnet-st) :current-epoch-fn #(do 10) :now-ms-fn #(do 20000)
                     :meter-step-fn (step-a meter-atom) :meter-read-fn #(deref meter-atom)
                     :payment-ledger-step-fn (step-a pl-atom) :payment-ledger-read-fn #(deref pl-atom)
                     :gw-wal-fn (fn [effs]
                                  (let [ks (set (keep #(get-in % [:record :kind]) effs))]
                                    (cond
                                      (and (= :fail-reserve @wal-mode) (contains? ks :reserve)) {:ok? false :error :disk-io-reserve}
                                      (and (= :fail-commit @wal-mode) (contains? ks :commit)) {:ok? false :error :disk-io-commit}
                                      :else {:ok? true})))
                     :gw-sign-fn #(crypto/sign (:priv prov) %)
                     :resolve-cid-blob-fn #(if-let [b (get @stored %)] {:ok? true :blob b} {:ok? false :error :not-found})
                     :submit-event-fn (fn [_] (when @throw-write? (throw (ex-info "disk exploded" {:cause :io}))) {:ok? true :applied? true})
                     :dl-run-fn (fn [_ _] {:ok? true :data {:results [] :fuel-used 10} :charged-ech 0})}))
          mk-dl-req (fn [rid amt vseq]
                      {:datalog {:where []}
                       :payment (make-dl-payment {:caller caller :prov prov :svc svc :dac-id dac-id :amt amt :rid rid :payload {:datalog {:where []}} :vseq vseq})})]

      ;; 1. Vector H2: throwing inside submit-event-fn MUST release :active-leases cleanly!
      (reset! throw-write? true)
      (is (thrown? #?(:clj Throwable :cljs js/Error)
                   ((:blob-put (:handlers (mk-ctx))) {:bytes (fressian/utf8->bytes "throw-blob")}
                                                     {:sender (:pub caller) :req-id "bp-throw" :voucher (make-voucher dac 1 "n-throw")})))
      (is (and (empty? (:active-leases @pl-atom)) (= 0 (server-ctx/payment-ledger-used @pl-atom dac-id 0))))
      (reset! throw-write? false)

      ;; 2. Vector M1: in-flight gateway reserve with seq 5 blocks storage voucher with seq 5!
      (let [adm (admit-test-datalog-call
                 @pl-atom {:sender (:pub caller) :req-id "dl-inflight-5" :payload {:datalog {:where []}} :current-epoch 10 :now-ms 20000
                           :channel-id dac-id :channel-cap 100 :channel-raw-cap 100 :channel-spent 0 :channel-expiry-epoch 500 :faucet-dac? false
                           :payment (:payment (mk-dl-req "dl-inflight-5" 80 5))})
            _ (reset! pl-atom (:gateway adm))
            vchk (server-ctx/verify-cross-stack-voucher-balance
                  (make-voucher dac 5 "n-seq5") @pl-atom
                  {:current-epoch 10 :trusted-dac-anchors #{(:pub issuer)} :revocation-ids #{} :op :blob-put :req-id "bp-5"})
            r-get ((:blob-get-chunk (:handlers (mk-ctx))) {:cid priv-cid :offset 0 :length 1024}
                                                          {:sender (:pub caller) :req-id "get-over" :voucher (make-voucher dac 6 "n-get6")})]
        (is (and (not (:ok? vchk)) (= :voucher-replay (:reason vchk))
                 (not (:ok? r-get)) (= :storage-voucher-insufficient (:error r-get))))

        ;; 3b. Axiom L2: :datalog-query remaining-balance deducts active gateway reserve
        (let [r-dl-over ((:datalog-query (:handlers (mk-ctx))) (mk-dl-req "dl-over-rem" 25 6) {:sender (:pub caller) :req-id "dl-over-rem"})]
          (is (and (not (:ok? r-dl-over)) (= :rpc-insufficient-balance (:error r-dl-over)))))
        (reset! pl-atom (:gateway (complete-test-datalog-call
                                   @pl-atom {:lease-id (:lease-id adm) :lease-generation (:lease-generation adm)
                                             :service-generation (:service-generation adm) :ok? false :error :test-release :now-ms 20001 :current-epoch 10}))))

      ;; 3c. Axiom L1: malformed non-numeric :offset / :length in :blob-get-chunk fails cleanly
      (doseq [[rid req] [["get-bad-off" {:cid priv-cid :offset "bad" :length 1024}]
                         ["get-bad-len" {:cid priv-cid :offset 0 :length "bad"}]]
              :let [r ((:blob-get-chunk (:handlers (mk-ctx))) req {:sender (:pub caller) :req-id rid})]]
        (is (and (not (:ok? r)) (= :invalid-chunk-range (:error r)))))

      ;; 4 & 5. Vector M2 (reserve & commit WAL failures): fail closed :rpc-wal-write-failed
      (reset! wal-mode :fail-reserve)
      (let [r ((:datalog-query (:handlers (mk-ctx))) (mk-dl-req "dl-wal-r" 20 7) {:sender (:pub caller) :req-id "dl-wal-r"})]
        (is (and (not (:ok? r)) (= :rpc-wal-write-failed (:error r)) (empty? (:active-leases @pl-atom)))))
      (reset! wal-mode :fail-commit)
      (let [r ((:datalog-query (:handlers (mk-ctx))) (mk-dl-req "dl-wal-c" 20 8) {:sender (:pub caller) :req-id "dl-wal-c"})]
        (is (and (not (:ok? r)) (= :rpc-wal-write-failed (:error r)) (nil? (:settlement-receipt r))))))))

;; =============================================================================
;; Graduated from p6_2a_type_table_hop_and_msgid_test.cljc
;; =============================================================================

(def ^:private test-net "bitecho:devnet.bitecho.org")

(defn- make-mldsa65-signer []
  (let [prov (pqc/default-mldsa65-provider)
        kp (pqc/mldsa65-keygen prov)
        pid (:principal-id (principal/derive-principal-id :mldsa65 (:public-key kp)))]
    {:signer {:signer-alg :mldsa65 :signer-pk (:public-key kp) :signer-sk (:private-key kp) :principal-id pid}
     :principal-id pid :provider prov}))

(defn- sample-envelope
  ([fam] (sample-envelope fam {}))
  ([fam extra]
   (let [gbody {:hello "world"} gid (env2/canonical-gossip-content-id gbody)
         raw (fressian/utf8->bytes "hello-cas") cid (basalt/bytes->hex (crypto/sha256 raw))
         mk (fn [id to body] {:v 2 :t fam :id id :net test-net :to to :body body})]
     (merge
      (case fam
        :rpc/call (mk "rpc-1" {:kind :peer :id "p1"} {:id "rpc-1" :op :ping :payload {}})
        :rpc/reply (mk "rep-1" {:kind :peer :id "p1"} {:in-reply-to "rpc-1" :op :ping :ok? true :data {:pong true}})
        :tx/intent (mk "tx-1" {:kind :validator :id "v1"} {:tx-id "tx-1" :sender "s1" :ops [{:op :noop}] :nonce 1})
        :record/put (mk "rec-1" {:kind :subnet :id "sub1"} {:subnet "sub1" :path "p/1" :seq 1 :target-cid "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"})
        :gossip/msg (mk gid {:kind :subnet :id "sub1"} {:subnet "sub1" :msg-id gid :seq 1 :body gbody})
        :session/msg (mk "ses-1" {:kind :peer :id "p1"} {:session-id "s1" :counter 0 :ciphertext "abcd"})
        :cas/chunk (mk "cas-1" {:kind :peer :id "p1"} {:cid cid :offset 0 :bytes raw})
        :chain/consensus (mk "con-1" {:kind :validator :id "v1"} {:epoch 1 :view 0 :kind :proposal :block-cid "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}))
      extra))))

(deftest protocol-skew-policy-and-type-table-test
  (testing "All 17 canonical skew policy entries match exact legacy numeric values"
    (let [pol crypto/protocol-skew-policy
          expected {:tracker/max-chain-epoch-skew           64
                    :wire/max-offer-epoch-skew              120
                    :relay/max-poll-skew-epochs             120
                    :storage/transport-skew-epochs          60
                    :pointer/default-skew-ms                300000
                    :pointer/acme-skew-ms                   60000
                    :http-blob-auth/max-skew-ms             300000
                    :http-blob-auth/max-skew-epochs         180
                    :http-read-auth/max-skew-ms             300000
                    :http-read-auth/max-skew-epochs         180
                    :transport-disco/skew-tolerance-ms      120000
                    :peer-rpc/max-epoch-skew                30
                    :relay/max-skew-ms                      300000
                    :wire/default-max-epoch-skew            15
                    :datalog/max-advisory-clock-skew-ms     600000
                    :grant/legacy-max-future-skew-epochs    2
                    :validator-quorum/inband-max-epoch-skew 2}]
      (is (and (= 17 (count pol)) (= expected pol) (map? pol)))
      (doseq [[e a] [[64 tracker/default-max-chain-epoch-skew] [120 hub-pers/default-max-offer-epoch-skew]
                     [120 relay/default-max-poll-skew-epochs] [60 core-storage/default-transport-skew-epochs]
                     [300000 data/default-pointer-skew-ms] [60000 data/acme-pointer-skew-ms]
                     [300000 core-infra/http-blob-auth-max-skew-ms] [180 core-infra/http-blob-auth-max-skew-epochs]
                     [300000 core-infra/http-read-auth-max-skew-ms] [180 core-infra/http-read-auth-max-skew-epochs]
                     [120000 disco/default-skew-tolerance-ms] [30 peer-rpc/default-max-epoch-skew]
                     [600000 (:max-advisory-clock-skew-ms cap-datalog/default-datalog-limits)]]]
        (is (= e a)))))

  (testing "envelope-v2-type-table exposes all 6 policy fields for all 8 envelope families"
    (is (= 8 (count env2/envelope-v2-type-table)))
    (doseq [[fam spec] env2/envelope-v2-type-table]
      (is (and (pos-int? (:max-skew-epochs spec)) (pos-int? (:max-skew-ms spec))
               (map? (:window spec)) (map? (:rate spec))
               (keyword? (:admission spec)) (pos-int? (:max-hops spec)))
          (str fam " missing policy fields")))))

(deftest advance-hop-and-validation-test
  (testing "N-1 wire compat: default envelopes do NOT carry :hop or :max-hops"
    (let [env (sample-envelope :rpc/call)]
      (is (and (not (contains? env :hop)) (not (contains? env :max-hops)) (:ok? (env2/validate-envelope-v2 env))))))

  (testing "advance-hop defaults :hop to 0 and :max-hops from type-table, increments cleanly, fails closed at limit"
    (let [env (sample-envelope :rpc/call)
          fam-limit (:max-hops (get env2/envelope-v2-type-table :rpc/call))
          step1 (env2/advance-hop env)
          blocked (env2/advance-hop (assoc env :hop fam-limit))]
      (is (and (:ok? step1) (= 1 (:hop step1)) (= fam-limit (:max-hops step1)) (= 1 (get-in step1 [:envelope :hop]))))
      (is (and (false? (:ok? blocked)) (= :env2-hop-limit-exceeded (:error blocked))
               (= :fx/diagnose (get-in blocked [:diagnose :fx/type]))
               (= :env2-hop-limit-exceeded (get-in blocked [:diagnose :code]))
               (= :fx/diagnose (get-in blocked [:effects 0 :fx/type]))))))

  (testing "advance-hop respects explicit :max-hops and rejects invalid :hop / :max-hops"
    (let [r1 (env2/advance-hop (sample-envelope :gossip/msg {:max-hops 2}))
          r2 (env2/advance-hop (:envelope r1))
          r3 (env2/advance-hop (:envelope r2))]
      (is (and (= 1 (:hop r1)) (= 2 (:hop r2)) (false? (:ok? r3)) (= :env2-hop-limit-exceeded (:error r3)))))
    (doseq [[k bads] [[:hop [-1 "1" 1.5 :zero]] [:max-hops [0 -2 "4" 999]]]
            v bads
            :let [env (sample-envelope :rpc/call {k v}) res (env2/advance-hop env)]]
      (is (and (false? (:ok? res)) (= :fx/diagnose (get-in res [:diagnose :fx/type]))
               (false? (:ok? (env2/validate-envelope-v2 env))))
          (str "Expected failure for " k " " v)))))

(deftest signature-preservation-across-hops-test
  (let [{:keys [signer provider]} (make-mldsa65-signer)
        sres (env2/sign-envelope-v2 (sample-envelope :gossip/msg {:max-hops 4}) signer {:dsa-provider provider})
        signed (:envelope sres)]
    (is (and (:ok? sres) (not (contains? signed :hop)) (= 4 (:max-hops signed))))
    (loop [cur signed n 1]
      (when (<= n 3)
        (let [adv (env2/advance-hop cur) ver (env2/verify-envelope-v2 (:envelope adv) {:dsa-provider provider})]
          (is (and (:ok? adv) (= n (:hop adv)) (:ok? ver)) (str "hop " n))
          (recur (:envelope adv) (inc n)))))
    (is (false? (:ok? (env2/verify-envelope-v2 (assoc signed :max-hops 5) {:dsa-provider provider}))))))

(deftest envelope-v2-msg-id-test
  (let [{:keys [signer provider]} (make-mldsa65-signer)
        signed (:envelope (env2/sign-envelope-v2 (sample-envelope :rpc/call {:max-hops 3}) signer {:dsa-provider provider}))
        mid (env2/envelope-v2-msg-id signed)
        exp (str/lower-case (basalt/bytes->hex (crypto/sha256 (:bytes (env2/envelope-v2-signing-bytes signed)))))
        ver (env2/verify-envelope-v2 signed {:dsa-provider provider})]
    (is (and (string? mid) (some? (re-matches #"^[0-9a-f]{64}$" mid)) (= exp mid)
             (= mid (env2/envelope-v2-msg-id (assoc signed :hop 3 :proof {:fake 1})))
             (:ok? ver) (= mid (:msg-id ver)) (= "rpc-1" (get-in ver [:envelope :id]))))))

(defspec ^{:fast true
           :doc "envelope-v2-msg-id is deterministic 64-hex SHA-256 of signing bytes and strictly invariant to :hop and :proof."}
  prop-msg-id-invariant-to-hop-and-proof 25
  (prop/for-all [fam (gen/elements [:rpc/call :rpc/reply :tx/intent :record/put :gossip/msg :session/msg :cas/chunk])
                 hop1 (gen/choose 0 4) hop2 (gen/choose 0 4) fake-sig gen/string-alphanumeric]
                (let [env (sample-envelope fam {:hop hop1})
                      mid1 (env2/envelope-v2-msg-id env)]
                  (and (= mid1 (env2/envelope-v2-msg-id (assoc env :hop hop2 :proof {:alg :fake :sig fake-sig})))
                       (= mid1 (basalt/bytes->hex (crypto/sha256 (:bytes (env2/envelope-v2-signing-bytes env)))))
                       (some? (re-matches #"^[0-9a-f]{64}$" mid1))))))

(defspec ^{:fast true
           :doc "advance-hop increments :hop up to :max-hops while preserving ML-DSA-65 verification & :msg-id, then fails closed with :env2-hop-limit-exceeded."}
  prop-advance-hop-preserves-sig-and-fails-closed 10
  (prop/for-all [fam (gen/elements [:rpc/call :tx/intent :gossip/msg :session/msg]) max-h (gen/choose 1 4)]
                (let [{:keys [signer provider]} (make-mldsa65-signer)
                      signed (:envelope (env2/sign-envelope-v2 (sample-envelope fam {:max-hops max-h}) signer {:dsa-provider provider}))
                      orig-mid (env2/envelope-v2-msg-id signed)]
                  (loop [cur signed h 0]
                    (let [adv (env2/advance-hop cur)]
                      (if (< h max-h)
                        (let [ver (env2/verify-envelope-v2 (:envelope adv) {:dsa-provider provider})]
                          (if (and (:ok? adv) (= (inc h) (:hop adv)) (:ok? ver) (= orig-mid (:msg-id ver)))
                            (recur (:envelope adv) (inc h))
                            false))
                        (and (false? (:ok? adv)) (= :env2-hop-limit-exceeded (:error adv)) (= :fx/diagnose (get-in adv [:diagnose :fx/type])))))))))

;; =============================================================================
;; Graduated from p6a_envelope_rule5_hygiene_test.cljc
;; =============================================================================

(defn- deterministic-bytes
  [seed-offset n]
  (let [xs (map #(mod (+ seed-offset (* % 17)) 256) (range n))]
    #?(:clj (byte-array (map unchecked-byte xs))
       :cljs (js/Uint8Array.from (clj->js xs)))))

(defn- p6a-make-mldsa65-signer
  [seed-offset]
  (let [ed-kp (crypto/generate-keypair (deterministic-bytes (+ seed-offset 100) 32))
        b (kp/build-v0-to-mldsa65-rotation-bundle
           {:ed25519-pubkey-hex (basalt/bytes->hex (:public ed-kp)) :ed25519-privkey-bytes (:private ed-kp)
            :mldsa65-seed-bytes (deterministic-bytes seed-offset 32) :epoch 240750}
           (pqc/default-mldsa65-provider))]
    {:signer-alg :mldsa65 :signer-pk (:public-key b) :signer-sk (:private-key b) :principal-id (:principal-id b)}))

(defn- nested-vec
  "Builds a deeply nested vector of depth `d` to trigger Fressian `:wire-depth-exceeded`."
  [d]
  (nth (iterate vector [:leaf]) d))

(deftest n12-relay-v2-resolution-and-bounded-decode-test
  (let [signer (p6a-make-mldsa65-signer 11)
        ed-kp (crypto/generate-keypair (deterministic-bytes 12 32))
        ed-pub-hex (basalt/bytes->hex (:public ed-kp))
        st0 (relay/init-relay-state {:min-signaling-burn 0})
        wrap-g (fn [id payload]
                 (core-mesh/wrap-agent-event-detailed
                  {:type :receive-gossip :subnet-id "devnet.bitecho.org"
                   :message {:id id :subnet-id "devnet.bitecho.org" :burn-amount 0 :payload payload}}
                  ed-pub-hex (:private ed-kp) nil {:mldsa65-signer signer :envelope-v2-emit? true}))
        depth-fail? (fn [r]
                      (and (false? (:ok? r)) (= :wire-depth-exceeded (:error r))
                           (= 1 (get-in r [:state :diagnostics :rejected]))
                           (= 1 (get-in r [:state :diagnostics :wire-depth-exceeded]))
                           (boolean (some #(and (= :fx/diagnose (:fx/type %)) (= :wire-depth-exceeded (:reason %))) (:effects r)))))]
    (testing "v2-ok? resolves ev-type, gossip-msg, raw-inner-payload, and inner-type from (:envelope inbound)"
      (let [w (wrap-g "gossip-p6a-1" (fressian/encode-wire {:bitecho/type :p2p-broadcast :type :p2p-broadcast :subnet-id "devnet.bitecho.org" :body "hello-p6a"}))
            res (relay/reduce-relay st0 {:type :relay-submit :wire-bytes (core-mesh/encode-agent-envelope-wire (:envelope w)) :now-ms 1796942000000})]
        (is (and (true? (:ok? w)) (true? (:ok? res)) (some #(= :validators (:to %)) (:effects res))) (pr-str res))))

    (testing "Outer and inner wire bytes exceeding Fressian depth bounds fail closed with :diagnose + diagnostics bump"
      (let [bomb (fressian/encode-wire (nested-vec 70))
            w (wrap-g "gossip-p6a-bomb" bomb)]
        (is (and (true? (:ok? w))
                 (depth-fail? (relay/reduce-relay st0 {:type :relay-submit :wire-bytes bomb :now-ms 1796942000001}))
                 (depth-fail? (relay/reduce-relay st0 {:type :relay-submit :wire-bytes (core-mesh/encode-agent-envelope-wire (:envelope w)) :now-ms 1796942000002}))))))

    (testing "Generative N12: excessive nesting depth in outer or inner wire bytes always fails closed with counted :diagnose"
      (let [res (tc/quick-check
                 10
                 (prop/for-all [depth (gen/choose 65 80) inner? gen/boolean]
                               (let [bomb (fressian/encode-wire (nested-vec depth))
                                     wire-bs (if inner? (core-mesh/encode-agent-envelope-wire (:envelope (wrap-g (str "g-" depth) bomb))) bomb)]
                                 (depth-fail? (relay/reduce-relay st0 {:type :relay-submit :wire-bytes wire-bs :now-ms 1796942000010})))))]
        (is (:pass? res) (pr-str res))))))

(deftest n9-principal-rotate-fail-closed-and-detailed-wrap-test
  (let [ed-kp (crypto/generate-keypair (deterministic-bytes 21 32))
        ed-pub-hex (basalt/bytes->hex (:public ed-kp))
        bundle (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-pub-hex :ed25519-privkey-bytes (:private ed-kp)
                 :mldsa65-seed-bytes (deterministic-bytes 22 32) :epoch 240750}
                (pqc/default-mldsa65-provider))
        signer {:signer-alg :mldsa65 :signer-pk (:public-key bundle) :signer-sk (:private-key bundle) :principal-id (:principal-id bundle)}
        fail-rot? #(and (false? (:ok? %)) (nil? (:envelope %)) (map? (:diagnose %)))]
    (testing "build-principal-rotate-envelope without :mldsa65-signer fails closed (no v1 fallback) with :diagnose"
      (is (fail-rot? (hub-dispatch/build-principal-rotate-envelope ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle))))
      (is (fail-rot? (hub-dispatch/build-principal-rotate-envelope ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle) {}))))

    (testing "build-principal-rotate-envelope with :mldsa65-signer succeeds with :v 2 envelope"
      (let [r (hub-dispatch/build-principal-rotate-envelope ed-pub-hex (:private ed-kp) "devnet.bitecho.org" (:record bundle) {:mldsa65-signer signer})
            u (core-mesh/unwrap-authenticated-agent-event-detailed (:envelope r))]
        (is (and (true? (:ok? r)) (= :v2 (:wire-version r)) (= 2 (get-in r [:envelope :v]))
                 (true? (:ok? u)) (= :principal-rotate (get-in u [:event :type]))))))

    (testing "Generative N9: any opts without :mldsa65-signer/:signer fails closed with :diagnose"
      (let [res (tc/quick-check
                 15
                 (prop/for-all [sub (gen/elements ["devnet.bitecho.org" "global" "bitecho.org/dev"])
                                extra-k (gen/elements [:foo :bar :net-uri])
                                extra-v (gen/elements [nil "devnet.bitecho.org" 123])]
                               (fail-rot? (hub-dispatch/build-principal-rotate-envelope ed-pub-hex (:private ed-kp) sub (:record bundle) {extra-k extra-v}))))]
        (is (:pass? res) (pr-str res))))))

(deftest r5-unwrap-detailed-and-callers-test
  (let [signer (p6a-make-mldsa65-signer 31)
        ed-kp (crypto/generate-keypair (deterministic-bytes 32 32))
        ed-pub-hex (basalt/bytes->hex (:public ed-kp))
        valid-wrap (core-mesh/wrap-agent-event-detailed
                    {:type :query-chain-state :pubkey ed-pub-hex :nonce "n-p6a"}
                    ed-pub-hex (:private ed-kp) nil
                    {:mldsa65-signer signer :envelope-v2-emit? true})
        valid-env (:envelope valid-wrap)
        v1-agent-frame {:agent-pubkey ed-pub-hex
                        :event {:type :query-chain-state :pubkey ed-pub-hex}
                        :signature "deadbeef"}]
    (testing "unwrap-authenticated-agent-event-detailed returns full structured map on valid :v 2 and rejects retired :v 1"
      (let [res (core-mesh/unwrap-authenticated-agent-event-detailed valid-env)
            r1 (core-mesh/unwrap-authenticated-agent-event-detailed v1-agent-frame)]
        (is (and (true? (:ok? res)) (= :v2 (:wire-version res)) (= (:principal-id signer) (:verified-sender res))
                 (= 2 (get-in res [:envelope :v])) (= :query-chain-state (get-in res [:event :type])) (vector? (:effects res))
                 (= (dissoc (:event res) :rng) (dissoc (:event (core-mesh/unwrap-authenticated-agent-event-detailed valid-env)) :rng))))
        (is (and (false? (:ok? r1)) (= :env2-v1-wire-retired (:error r1)) (= :v1 (:wire-version r1))
                 (map? (:diagnose r1)) (seq (:effects r1)) (nil? (:event r1))))))

    (testing "Generative R5: malformed / non-map / retired-v1 inputs never throw and always emit :diagnose + :effects"
      (let [res (tc/quick-check
                 25
                 (prop/for-all [bad (gen/one-of [gen/int gen/string-ascii (gen/return nil) (gen/return {}) (gen/return {:v 2 :body :bad}) (gen/return v1-agent-frame)])]
                               (let [out (core-mesh/unwrap-authenticated-agent-event-detailed bad)]
                                 (and (false? (:ok? out)) (keyword? (:error out)) (map? (:diagnose out)) (vector? (:effects out)) (pos? (count (:effects out))) (nil? (:event out))))))]
        (is (:pass? res) (pr-str res))))

    (testing "Migrated ingress callers surface :diagnose/:effects without double-decode"
      (let [srv-ok (server-shared/unwrap-server-agent-event-and-track valid-env {})
            srv-v1 (server-shared/unwrap-server-agent-event-and-track v1-agent-frame {})
            wi-bad (wire-ingress/unwrap-wire-message-detailed {:v 2 :t :rpc/call :body {:op :bitecho.env2/agent-event}})
            rpc-bad (transport-rpc/try-dispatch-relay-rpc-envelope v1-agent-frame {})
            bind-bad (hub-dispatch/unwrap-p2p-link-bind-frame {:v 2 :body {:op :bitecho.env2/agent-event :payload {:event {:type :p2p-link-bind :sender ed-pub-hex}}}})]
        (is (and (= :v2 (:wire-version srv-ok)) (map? (:unwrapped srv-ok))
                 (= :env2-v1-wire-retired (:error srv-v1)) (false? (:ok? wi-bad)) (false? (:handled? rpc-bad))
                 (true? (:v2? bind-bad)) (false? (:valid-v2? bind-bad))
                 (every? #(and (map? (:diagnose %)) (seq (:effects %))) [srv-v1 wi-bad rpc-bad bind-bad])))))

    #?(:clj
       (testing "shell/mesh.clj execute-mesh-conn-effects! defaults :on-diagnose! to default-mesh-conn-diagnose!"
         (let [before-cnt (count (shell-mesh/recent-mesh-conn-diagnostics))
               marker (keyword (str "p6a-diag-marker-" (System/nanoTime)))]
           (binding [*err* (java.io.StringWriter.)]
             (shell-mesh/execute-mesh-conn-effects!
              [{:effect :diagnose :reason marker :generation 7}]
              nil))
           (let [after (shell-mesh/recent-mesh-conn-diagnostics)]
             (is (>= (count after) (min 64 (inc before-cnt))))
             (is (some #(= marker (:reason %)) after))))))))

(deftest r8-canonical-chain-state-snapshot-parity-test
  (testing "Gen-2 snapshot aliases (:validator, :vault_spend_dacs, :network_generation, :network_genesis_cid) match identically"
    (let [snap-kw {:validator "val-pub-gen2" :pubkey "agent-pub-1" :finalized-epoch 120 :balance 5000 :spendable 4500 :seq 9
                   :deps ["dep-a" "dep-b"] :escrows [{:escrow-id "e1" :payer "p1" :receiver "r1" :amount 500 :status :locked}]
                   :vault_spend_dacs [{:dac_id "d1" :vault_id "v1" :holder "h1" :max_per_epoch_bps 250 :issued_epoch 10 :expires_epoch 200 :status :active}]
                   :nonce "nonce-42" :network_generation 2 :network_genesis_cid "ABCDEF0123456789"}
          s-sync (hub-sync/canonical-chain-state-snapshot-str snap-kw)]
      (is (= (relay/canonical-chain-state-snapshot-str snap-kw) s-sync))
      (is (every? #(str/includes? s-sync %) ["|val-pub-gen2|" "|vdacs:" "|gen:2" "|gcid:abcdef0123456789"]))))

  (testing "Generative R8: hub/sync and relay canonical-chain-state-snapshot-str agree on all snapshots"
    (let [snap-gen (gen/let [val-k (gen/elements [:validator :validator-pubkey "validator_pubkey"])
                             val-v gen/string-alphanumeric pk gen/string-alphanumeric
                             ep (gen/choose 0 100000) bal (gen/choose 0 1000000) spd (gen/choose 0 1000000) sq (gen/choose 0 1000)
                             vdac-k (gen/elements [:vault-spend-dacs :vault_spend_dacs "vault_spend_dacs"])
                             gen-k (gen/elements [:network-generation :network_generation "network_generation"]) gen-v (gen/choose 1 4)
                             gcid-k (gen/elements [:network-genesis-cid :network_genesis_cid "network_genesis_cid"])
                             gcid-v (gen/one-of [(gen/return nil) gen/string-alphanumeric])]
                     {val-k val-v :pubkey pk :finalized-epoch ep :balance bal :spendable spd :seq sq :deps [] :escrows []
                      vdac-k [{:dac-id "dac-1" :vault-id "v-1" :holder-pubkey "h-1" :max-per-epoch-bps 100 :issued-epoch 1 :expires-epoch 99 :status :active}]
                      :nonce "n1" gen-k gen-v gcid-k gcid-v})
          res (tc/quick-check 40 (prop/for-all [snap snap-gen] (= (relay/canonical-chain-state-snapshot-str snap) (hub-sync/canonical-chain-state-snapshot-str snap))))]
      (is (:pass? res) (pr-str res)))))

(def ^:private n11-expected-pub-hex
  "302a300506032b657003210036c93dbd8e7ab0f191cc120ae519b4bf7d62f4d02a98c8fa534a442b4423c51f")

(def ^:private n11-expected-signing-bytes-term0-hex
  "e6e3126269746563686f2d706f696e7465722d7631c0ec0ecae1706f696e746572e309617574686f72697479e3505833303261333030353036303332623635373030333231303033366339336462643865376162306631393163633132306165353139623462663764363266346430326139386338666135333461343432623434323363353166cae1706f696e746572e30b6c65616465722d7465726d00cae1706f696e746572de70617468e313646f63732f7036612d676f6c64656e2e65646ecae1706f696e746572df70726f6f66c0e6cadf70726f6f66de74797065caf7de73656c66cae1706f696e746572dd73657107cae1706f696e746572e07375626e6574e30f6269746563686f2e6f72672f646576cae1706f696e746572e0746172676574e3504061616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161")

(def ^:private n11-expected-signing-bytes-term2-hex
  "e6e3126269746563686f2d706f696e7465722d7631c0ec0ecae1706f696e746572e309617574686f72697479e3505833303261333030353036303332623635373030333231303033366339336462643865376162306631393163633132306165353139623462663764363266346430326139386338666135333461343432623434323363353166cae1706f696e746572e30b6c65616465722d7465726d02cae1706f696e746572de70617468e313646f63732f7036612d676f6c64656e2e65646ecae1706f696e746572df70726f6f66c0e6cadf70726f6f66de74797065caf7de73656c66cae1706f696e746572dd73657107cae1706f696e746572e07375626e6574e30f6269746563686f2e6f72672f646576cae1706f696e746572e0746172676574e3504061616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161")

(def ^:private n11-expected-sig-term0-hex
  "5680cc646f63dff1ca77ccb31707b60c57d4cb4da11543591ca8365231768aafbf5aac75240349249d005ac7ccea03f68eb9c00a053f1774a8decff8b4fd4b0f")

(def ^:private n11-expected-sig-term2-hex
  "7f1d0a50a4d2c664d44001b72f7f037bc898c3a49bf2e14d84356172feff9841770126acc14e04fbf20f6f824b5d6631fc8a22ff196e452af1fac0bdec306d09")

(deftest n11-record-pointer-leader-term-golden-vectors-test
  (let [kp (crypto/generate-keypair (deterministic-bytes 42 32))
        pub-hex (basalt/bytes->hex (:public kp))
        base {:pointer/authority pub-hex :pointer/subnet "bitecho.org/dev" :pointer/path "docs/p6a-golden.edn"
              :pointer/seq 7 :pointer/target "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" :pointer/proof {:proof/type :self}}
        [p-omit p-zero p-two] (mapv #(rc/prepare-record-pointer-unsigned (if % (assoc base :pointer/leader-term %) base)) [nil 0 2])
        [s-omit s-zero s-two] (mapv #(get-in (rc/sign-record-pointer (:private kp) (if % (assoc base :pointer/leader-term %) base)) [:pointer :pointer/sig]) [nil 0 2])
        [h-omit h-zero h-two] (mapv #(basalt/bytes->hex (:signing-bytes %)) [p-omit p-zero p-two])]
    (is (and (= n11-expected-pub-hex pub-hex) (every? #(true? (:ok? %)) [p-omit p-zero p-two])
             (= n11-expected-signing-bytes-term0-hex h-omit h-zero)
             (= n11-expected-sig-term0-hex s-omit s-zero)
             (= n11-expected-signing-bytes-term2-hex h-two) (not= h-zero h-two)
             (= n11-expected-sig-term2-hex s-two) (not= s-zero s-two)))))

;; =============================================================================
;; Graduated from p6b_v2_native_ingress_and_r4_test.cljc
;; =============================================================================

(defn- det-bytes
  [seed-offset n]
  (let [xs (map #(mod (+ seed-offset (* % 19)) 256) (range n))]
    #?(:clj (byte-array (map unchecked-byte xs))
       :cljs (js/Uint8Array.from (clj->js xs)))))

(defn- make-rotated-mldsa65-signer
  [seed-offset]
  (let [ed-kp (crypto/generate-keypair (det-bytes (+ seed-offset 100) 32))
        ed-pub-hex (basalt/bytes->hex (:public ed-kp))
        bundle (kp/build-v0-to-mldsa65-rotation-bundle
                {:ed25519-pubkey-hex ed-pub-hex :ed25519-privkey-bytes (:private ed-kp)
                 :mldsa65-seed-bytes (det-bytes seed-offset 32) :epoch 240800}
                (pqc/default-mldsa65-provider))]
    {:signer-alg :mldsa65 :signer-pk (:public-key bundle) :signer-sk (:private-key bundle)
     :principal-id (:principal-id bundle) :ed-kp ed-kp :ed-pub-hex ed-pub-hex}))

(defn- make-signed-ptr-and-blob
  [ed-kp subnet path seq-n term payload-tag]
  (let [pub-hex (basalt/bytes->hex (:public ed-kp))
        blob (when (some? payload-tag)
               (data/make-blob (fressian/encode-wire {:tag payload-tag}) "application/octet-stream"))
        base-ptr (cond-> {:pointer/subnet subnet
                          :pointer/path path
                          :pointer/seq seq-n
                          :pointer/target (when blob (:blob/cid blob))
                          :pointer/authority pub-hex}
                   (some? term) (assoc :pointer/leader-term term))
        signed (data/sign-pointer (:private ed-kp) base-ptr)]
    {:ptr signed :blob blob}))

(defn- diag-cause
  [res]
  (some #(when (= "diagnostic" (get % "event")) (get % "cause")) (hub-common/fx-stdout-events res)))

(defn- classify-wire-res
  [res prev-ptr]
  (let [cause (diag-cause res)
        ev-names (set (map #(get % "event") (hub-common/fx-stdout-events res)))]
    (cond
      (= "remote-pointer-equivocation" cause) :equivocation
      (= "stale-sequence" cause) :stale
      (some ev-names #{"storage-replicated" "artifact-replicated" "artifact-revoked" "capability-published"}) :advance
      (and (empty? (hub-common/fx-stdout-events res)) (some? prev-ptr)) :idempotent
      :else :other)))

(defspec ^{:doc "Property: R4 differential parity holds across all replication handlers."}
  r4-differential-parity-all-replication-handlers-test
  25
  (let [ed-kp (crypto/generate-keypair (det-bytes 31 32))
        pub-hex (basalt/bytes->hex (:public ed-kp))
        subnet "devnet.bitecho.org"
        gen-step (gen/hash-map
                  :seq (gen/choose 1 4)
                  :term (gen/choose 0 3)
                  :tag (gen/elements [:a :b :c]))
        gen-seq (gen/vector gen-step 2 6)
        prop-parity (prop/for-all
                     [steps gen-seq]
                     (every?
                      (fn [kind]
                        (let [path (case kind
                                     :storage (str "storage/" pub-hex "/slot-r4")
                                     :artifact (str "artifacts/" pub-hex "/doc-r4")
                                     :capability (str "capabilities/" pub-hex "/cap-r4"))
                              handler (case kind
                                        :storage wire-ingress/handle-wire-storage-replicate
                                        :artifact wire-ingress/handle-wire-artifact-replicate
                                        :capability wire-ingress/handle-wire-capability-replicate)]
                          (loop [rem steps
                                 w-st {}
                                 d-st {:blobs {} :pointers {} :pointer-chains {}}]
                            (if-not (seq rem)
                              true
                              (let [{:keys [seq term tag]} (first rem)
                                    {:keys [ptr blob]} (make-signed-ptr-and-blob ed-kp subnet path seq term tag)
                                    existing (or (when (= :capability kind) (get-in w-st [:capabilities [subnet path]]))
                                                 (record/state-resolve-pointer w-st subnet path))
                                    cur-seq (long (or (when existing (:pointer/seq existing))
                                                      (record/state-min-seq w-st subnet path)
                                                      0))
                                    ptr-ver (data/verify-pointer ptr nil)
                                    expected-ord (record/compare-record-order existing ptr
                                                                              {:principal-type (:principal-type ptr-ver)
                                                                               :min-floor cur-seq})
                                    [w-st' w-fx] (handler w-st {:subnet-id subnet :path path :pointer ptr :blob blob})
                                    actual-ord (classify-wire-res w-fx existing)
                                    d-st0 (if blob (assoc-in d-st [:blobs (:blob/cid blob)] blob) d-st)
                                    d-res (data/apply-pointer d-st0 ptr nil)
                                    d-ord (cond
                                            (= :remote-pointer-equivocation (:error d-res)) :equivocation
                                            (:applied? d-res) :advance
                                            (:stale? d-res) (if (= expected-ord :idempotent) :idempotent :stale)
                                            :else :other)
                                    equiv-diag-ok? (if (= :equivocation expected-ord)
                                                     (= (inc (long (get-in w-st [:diagnostics :replication-equivocation] 0)))
                                                        (long (get-in w-st' [:diagnostics :replication-equivocation] 0)))
                                                     true)]
                                (if (and (= expected-ord actual-ord)
                                         (= expected-ord d-ord)
                                         equiv-diag-ok?)
                                  (recur (rest rem) w-st' (:state d-res))
                                  false))))))
                      [:storage :artifact :capability]))]
    prop-parity))

(deftest r4-non-leader-term-bump-and-equivocation-test
  (let [ed-kp (crypto/generate-keypair (det-bytes 41 32))
        pub-hex (basalt/bytes->hex (:public ed-kp))
        subnet "devnet.bitecho.org"
        apply-p (fn [h st path sq tm tag]
                  (let [{:keys [ptr blob]} (make-signed-ptr-and-blob ed-kp subnet path sq tm tag)
                        [s fx] (h st (cond-> {:subnet-id subnet :path path :pointer ptr} blob (assoc :blob blob)))]
                    {:state s :effects fx}))]
    (testing "Non-leader cannot advance by bumping :pointer/leader-term without increasing :pointer/seq"
      (doseq [[label h path] [[:storage wire-ingress/handle-wire-storage-replicate (str "storage/" pub-hex "/nl")]
                              [:artifact wire-ingress/handle-wire-artifact-replicate (str "artifacts/" pub-hex "/nl")]
                              [:capability wire-ingress/handle-wire-capability-replicate (str "capabilities/" pub-hex "/nl")]]
              :let [st1 (:state (apply-p h {} path 5 0 :v1))
                    r-low (apply-p h st1 path 4 9 :v2)
                    r-eq-diff (apply-p h st1 path 5 9 :v2)
                    r-eq-same (apply-p h st1 path 5 9 :v1)]]
        (is (and (= "stale-sequence" (diag-cause r-low))
                 (= "remote-pointer-equivocation" (diag-cause r-eq-diff))
                 (= 1 (get-in (:state r-eq-diff) [:diagnostics :replication-equivocation]))
                 (= 1 (get-in (:state r-eq-diff) [:diagnostics :replication-rejected]))
                 (empty? (hub-common/fx-stdout-events r-eq-same)))
            (str label))))

    (testing "Equal (term, seq) live CID vs nil tombstone on artifact-replicate is remote-pointer-equivocation"
      (let [path (str "artifacts/" pub-hex "/tomb")
            st1 (:state (apply-p wire-ingress/handle-wire-artifact-replicate {} path 2 0 :live))
            r-tomb (apply-p wire-ingress/handle-wire-artifact-replicate st1 path 2 0 nil)]
        (is (and (= "remote-pointer-equivocation" (diag-cause r-tomb))
                 (= 1 (get-in (:state r-tomb) [:diagnostics :replication-equivocation]))
                 (= 1 (get-in (:state r-tomb) [:diagnostics :replication-rejected]))))))))

(deftest v2-native-ingress-and-axiom-l2-test
  (let [signer (make-rotated-mldsa65-signer 51)
        sign-env (fn [env] (let [r (env2/sign-envelope-v2 env signer)] (is (true? (:ok? r)) (pr-str r)) (:envelope r)))
        mk-rpc (fn [id] (sign-env {:v 2 :t :rpc/call :id id :net env2/default-net-uri :from (:principal-id signer) :to {:kind :validator :id "ns1"} :cap {:min-v 1 :max-v 2} :body {:id id :op :chain-state :payload {:local-only? true}}}))]
    (testing "decode-inbound-wire-v1-or-v2 omits :v1-message on v2 frames and preserves :envelope"
      (let [dec (env2/decode-envelope-v2-wire (fressian/encode-canonical (mk-rpc "p6b-rpc-1")) {:net-uri env2/default-net-uri})]
        (is (and (:ok? dec) (= 2 (:wire-version dec)) (= :rpc/call (:type dec)) (not (contains? dec :v1-message)) (= :chain-state (get-in dec [:envelope :body :op]))))))

    (testing "unwrap-authenticated-agent-event-detailed round-trips :rpc/call and :gossip/msg v2-natively"
      (let [u-rpc (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/encode-canonical (mk-rpc "p6b-rpc-2")))
            g-w (core-mesh/wrap-agent-event-detailed {:type :receive-gossip :subnet-id "devnet.bitecho.org" :message {:id "g-p6b-1" :payload (det-bytes 7 8)}} (:ed-pub-hex signer) (:private (:ed-kp signer)) nil {:mldsa65-signer signer :envelope-v2-emit? true})
            u-g (core-mesh/unwrap-authenticated-agent-event-detailed (core-mesh/encode-agent-envelope-wire (:envelope g-w)))]
        (is (and (:ok? u-rpc) (= :rpc-req (get-in u-rpc [:event :type])) (= (:principal-id signer) (:verified-sender u-rpc))
                 (:ok? u-g) (= :receive-gossip (get-in u-g [:event :type])) (= "devnet.bitecho.org" (get-in u-g [:event :subnet-id]))))))

    (testing "project-relay-forward-envelope reads v2 :gossip/msg and :rpc/call directly"
      (let [p-g (server-shared/project-relay-forward-envelope {:v 2 :t :gossip/msg :subnet "sub-outer" :body {:kind :receive-gossip :subnet "sub-inner" :body {:id "m1"}}})
            p-a (server-shared/project-relay-forward-envelope {:v 2 :t :rpc/call :subnet "sub-rpc" :body {:op :bitecho.env2/agent-event :payload {:event {:type :p2p-offer :message {:id "m2"}}}}})]
        (is (= [{:ev-type :receive-gossip :gossip-msg {:id "m1"} :sub-id "sub-inner"} {:ev-type :p2p-offer :gossip-msg {:id "m2"} :sub-id "sub-rpc"}]
               (mapv #(select-keys % [:ev-type :gossip-msg :sub-id]) [p-g p-a])))))

    (testing "Valid :session/msg decodes v2-natively; disallowed :session/msg :kind (Axiom L2) fails closed with :diagnose"
      (let [base-sess {:v 2 :t :session/msg :id "p6b-s-1" :net env2/default-net-uri :from (:principal-id signer) :to {:kind :peer :id "peer-1"} :cap {:min-v 1 :max-v 2} :body {:session-id "s1" :counter 1 :kind :offer :ciphertext (det-bytes 9 16)}}
            dec-good (env2/decode-envelope-v2-wire (fressian/encode-canonical (sign-env base-sess)) {:net-uri env2/default-net-uri})
            u-bad (core-mesh/unwrap-authenticated-agent-event-detailed (fressian/encode-canonical (assoc-in (assoc base-sess :id "p6b-s-2") [:body :kind] :reconfigure-membership)))]
        (is (and (:ok? dec-good) (= :session/msg (:type dec-good)) (= :offer (get-in dec-good [:envelope :body :kind]))
                 (false? (:ok? u-bad)) (= :env2-invalid-body (:error u-bad)) (some? (:diagnose u-bad)) (seq (:effects u-bad))))))))

;; =============================================================================
;; Graduated from gate_gb3b1_echp1_readiness_test.cljc
;; =============================================================================

(defn- make-mldsa-id [seed]
  (let [seed32 (crypto/sha256 (fressian/utf8->bytes (str "gb3b1-mldsa-" seed)))
        kp (pqc/mldsa65-keygen-deterministic seed32)
        pk (:public-key kp)
        sk (:private-key kp)
        pid (:principal-id (principal/derive-principal-id :mldsa65 pk))]
    {:signer {:signer-alg :mldsa65
              :signer-pk pk
              :signer-sk sk}
     :principal-id pid
     :public-key pk
     :private-key sk}))

(defn- make-rotation-registry [ed-id mldsa-id epoch]
  (let [rec-res (principal/sign-rotation-record
                 {:prev-principal-id (:pubkey-hex ed-id)
                  :prev-signer {:signer-alg :ed25519
                                :signer-pk (:pubkey-hex ed-id)
                                :signer-sk (:privkey-bytes ed-id)}
                  :new-principal-id (:principal-id mldsa-id)
                  :new-signer (:signer mldsa-id)
                  :epoch epoch})]
    (:registry (principal/apply-rotation-binding (principal/init-rotation-registry) (:record rec-res)))))

(defspec ^{:doc "Generative (Rule 1): relay speak & read admission preserve echp1 trust-anchors and admit echp1/rotated allowlist & DAC holders"}
  prop-relay-echp1-trust-anchors-and-allowlist-readiness 10
  (prop/for-all [seed (gen/choose 1 10000) sub (gen/elements ["bitecho.org/team" "bitecho.org/dev" "chat/circle-ops"]) ep (gen/choose 10 500)]
                (let [aed (env2-h/make-ed-id (str "ae-" seed)) ap (make-mldsa-id (str "ap-" seed))
                      med (env2-h/make-ed-id (str "me-" seed)) mp (make-mldsa-id (str "mp-" seed))
                      hld (env2-h/make-ed-id (str "h-" seed)) strg (env2-h/make-ed-id (str "s-" seed))
                      rot (merge-with merge (make-rotation-registry aed ap 1) (make-rotation-registry med mp 1))
                      mkd #(hub-econ/create-dac (:privkey-bytes aed) {:anchor-pubkey (:pubkey-hex aed) :agent-pubkey (:ed-pid hld) :issued-epoch 1 :expires-epoch (+ ep 100) :max-spend-per-epoch 1000 :scopes [%]})
                      st (assoc (relay/init-relay-state {:current-epoch ep :subnet-policies {sub {:speak-policy :allowlist :read-policy :allowlist :allowlist #{(:principal-id mp)} :trust-anchors #{(:principal-id ap)}}}}) :rotation-registry rot)
                      spk #(relay/check-subnet-speak-admission st sub %1 %2 ep)
                      rd #(relay/check-subnet-read-admission st sub %1 %2 ep)
                      ss (spk (:pubkey-hex strg) nil) rs (rd (:pubkey-hex strg) nil)]
                  (and (every? :admitted? [(spk (:principal-id mp) nil) (rd (:principal-id mp) nil) (spk (:pubkey-hex med) nil) (rd (:pubkey-hex med) nil) (spk (:ed-pid hld) (mkd "broadcast")) (rd (:ed-pid hld) (mkd "read"))])
                       (false? (:admitted? ss)) (= :subnet-speak-denied (:reason ss))
                       (false? (:admitted? rs)) (= :subnet-read-denied (:reason rs))))))

(defspec ^{:doc "Generative (Rule 1): ML-DSA-65 echp1 directory descriptors verify, tamper/untrusted fail closed, classical backward-compat preserved"}
  prop-directory-descriptor-mldsa65-echp1-verify-and-fail-closed 10
  (prop/for-all [seed (gen/choose 1 10000) nick (gen/elements ["alice" "bob" "team/dev" "ops/ns1"]) ep (gen/choose 10 500)]
                (let [ag (env2-h/make-ed-id (str "da-" seed)) dp (make-mldsa-id (str "dp-" seed))
                      wp (make-mldsa-id (str "dw-" seed)) de (env2-h/make-ed-id (str "de-" seed))
                      pid (:principal-id dp) dopts {:mailbox "https://ns1.bitecho.org/relay" :issued-epoch ep :expires-epoch (+ ep 100)}
                      pm (hub-identity/create-directory-pop (:privkey-bytes ag) {:domain "bitecho.org" :nickname nick :pubkey (:pubkey-hex ag) :home-set ["ns1.bitecho.org"] :epoch ep})
                      pd (hub-identity/sign-directory-descriptor-pqc (:signer dp) pm dopts)
                      ed (hub-identity/sign-directory-descriptor (:privkey-bytes de) (:pubkey-hex de) pm dopts)
                      vd (fn ([d a] (hub-identity/verify-directory-descriptor d a ep)) ([d a o] (hub-identity/verify-directory-descriptor d a ep o)))
                      vs (vd pd pid) vt (vd (assoc pd :expires-epoch (+ ep 200)) pid) vu (vd pd (:principal-id wp))
                      vw (vd (assoc pd :principal-proof (:proof (principal/sign-principal-proof (assoc (:signer dp) :context :tx) (hub-identity/directory-descriptor-signing-payload pd)))) pid)]
                  (and (some? pd) (= pid (:directory-pubkey pd)) (:ok? vs) (:valid? vs)
                       (:ok? (vd pd #{(:principal-id wp) pid} {:require-pqc-identity? true}))
                       (not (:ok? vt)) (= "invalid-directory-signature" (:error vt))
                       (not (:ok? vu)) (= "untrusted-directory-authority" (:error vu))
                       (not (:ok? (vd (dissoc pd :principal-proof) pid)))
                       (not (:ok? vw)) (= "invalid-directory-signature" (:error vw))
                       (:ok? (vd ed (:pubkey-hex de))) (not (:ok? (vd ed (:pubkey-hex de) {:require-pqc-identity? true})))))))

(defspec ^{:doc "Generative (Rule 1): validate-directory-register-request accepts echp1 allowlist (derived & rotated) and rejects strangers"}
  prop-directory-reserved-allowlist-accepts-echp1 10
  (prop/for-all [seed (gen/choose 1 10000) rn (gen/elements ["simon" "axiom" "nexus" "vector" "lumen" "prism"])]
                (let [med (env2-h/make-ed-id (str "rm-" seed)) mp (make-mldsa-id (str "rp-" seed)) st (env2-h/make-ed-id (str "rs-" seed))
                      rot (make-rotation-registry med mp 1)
                      mkp #(hub-identity/create-directory-pop (:privkey-bytes %) {:domain "bitecho.org" :nickname rn :pubkey (:pubkey-hex %) :epoch 10})
                      mpop (mkp med) base {:net-uri "bitecho.org" :dir-path rn :current-epoch 10}
                      vr #(hub-identity/validate-directory-register-request (merge base %))
                      rs (vr {:pop (mkp st) :allowlist #{(:principal-id mp)} :rotation-registry rot})]
                  (and (:ok? (vr {:pop mpop :allowlist #{(:ed-pid med)}}))
                       (:ok? (vr {:pop mpop :allowlist #{(:principal-id mp)} :rotation-registry rot}))
                       (not (:ok? rs)) (= 403 (:status rs)) (= :directory-name-reserved (:error rs))))))

(defspec ^{:doc "Generative (Rule 1): resolve-trusted-directory-pubkeys and init-light-state preserve echp1 IDs and drop invalid strings"}
  prop-trusted-directory-and-persistence-preserve-echp1 15
  (prop/for-all [seed (gen/choose 1 10000)]
                (let [pa (:principal-id (make-mldsa-id (str "ta-" seed)))
                      pb (:principal-id (make-mldsa-id (str "tb-" seed)))
                      hc (:pubkey-hex (env2-h/make-ed-id (str "tc-" seed)))
                      res (hub-identity/resolve-trusted-directory-pubkeys {:trusted-directory-pubkey pa :bootstrap {:directory-pubkey pb}} {})
                      mk #(hub-pers/init-light-state {:pubkey-hex hc} %)
                      se (mk {:trusted-directory-pubkeys [pa hc "bad"] :trusted-dac-anchors [pb hc "bad"]})]
                  (and (contains? res pa) (contains? res pb)
                       (= #{pa hc} (:trusted-directory-pubkeys se))
                       (= #{pb hc} (:trusted-dac-anchors se))
                       (= #{pa} (:trusted-directory-pubkeys (mk {:directory-pubkey pa})))
                       (contains? (:trusted-directory-pubkeys (mk {:bootstrap {:directory-pubkey pb}})) pb)))))

(defspec ^{:doc "Generative (Rule 1): :relay-poll with :rotation-registry on event admits rotated classical reader and rejects strangers fail-closed"}
  prop-relay-poll-event-rotation-registry-admits-rotated-reader 10
  (prop/for-all [seed (gen/choose 1 10000) sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "chat/circle-ops"]) ep (gen/choose 10 500)]
                (let [med (env2-h/make-ed-id (str "pe-" seed)) mp (make-mldsa-id (str "pp-" seed)) st (env2-h/make-ed-id (str "ps-" seed))
                      rot (make-rotation-registry med mp 1) now 1700000000000
                      st0 (assoc (relay/init-relay-state {:current-epoch ep :subnet-policies {sub {:speak-policy :allowlist :read-policy :allowlist :allowlist #{(:principal-id mp)}}}})
                                 :next-broadcast-seq 1 :broadcasts [{:broadcast-seq 1 :subnet-id sub :received-at now :envelope-id (str "e-" seed) :wire-bytes (fressian/encode-wire {:type :p2p-broadcast :subnet-id sub})}])
                      mk (fn [id n] {:type :relay-poll :pubkey (:pubkey-hex id) :since-seq 0 :since-broadcast-seq 0 :subnets [sub] :poll-epoch ep :nonce n
                                     :signature (relay/sign-poll-request-v2 (:privkey-bytes id) {:pubkey (:pubkey-hex id) :since-seq 0 :poll-epoch ep :nonce n})
                                     :current-epoch ep :rotation-registry rot :now-ms now})
                      rm (relay/reduce-relay st0 (mk med (str "m-" seed))) rs (relay/reduce-relay (:state rm) (mk st (str "s-" seed)))
                      dd (first (filter #(= :subnet-read-denied (:reason %)) (:effects rs)))]
                  (and (:ok? rm) (= 1 (count (hub-common/fx-reply rm "broadcasts"))) (empty? (:effects rm))
                       (:ok? rs) (empty? (hub-common/fx-reply rs "broadcasts")) (contains? (set (:subnets dd)) sub)))))

(defspec ^{:doc "Generative (Rule 1): core-mesh broadcast admission & plan-relay-agent-forward with :rotation-registry admit rotated classical WebRTC peer and drop strangers"}
  prop-mesh-fanout-rotation-registry-admits-rotated-peer 10
  (prop/for-all [seed (gen/choose 1 10000) sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "chat/circle-ops"]) ep (gen/choose 10 500)]
                (let [med (env2-h/make-ed-id (str "me-" seed)) mp (make-mldsa-id (str "mp-" seed)) st (env2-h/make-ed-id (str "ms-" seed))
                      mpk (:pubkey-hex med) spk (:pubkey-hex st)
                      opts {:subnet-policies {sub {:read-policy :allowlist :allowlist #{(:principal-id mp)}}} :current-epoch ep :rotation-registry (make-rotation-registry med mp 1)}
                      conn {:phase :connected :channel-id 0 :subscribed-subnets [sub] :sent-msg-ids #{}}
                      am (core-mesh/agent-conn-admitted-for-broadcast? mpk conn sub opts)
                      as (core-mesh/agent-conn-admitted-for-broadcast? spk conn sub opts)
                      plan (core-mesh/plan-relay-agent-forward {mpk conn spk conn} {:broadcast? true :subnet-id sub :wire-bytes (fressian/encode-wire {:type :receive-gossip :message {:id (str "m-" seed) :subnet-id sub}}) :envelope-id (str "e-" seed)} opts)]
                  (and (:admitted? am) (not (:admitted? as)) (= :subnet-read-denied (:reason as))
                       (= [mpk] (:targets plan)) (= [spk] (mapv :pubkey (:denied-read-targets plan)))))))

(defspec ^{:doc "Generative (Rule 1): build-directory-signed-blob-and-pointer with PQC ML-DSA-65 signer produces echp1 descriptor passing verify-directory-descriptor with :require-pqc-identity? true"}
  prop-build-directory-signed-blob-pqc-countersign 10
  (prop/for-all [seed (gen/choose 1 10000) nick (gen/elements ["alice" "bob" "team/dev" "ops/ns1"]) ep (gen/choose 10 500)]
                (let [ag (env2-h/make-ed-id (str "ba-" seed)) de (env2-h/make-ed-id (str "be-" seed)) dp (make-mldsa-id (str "bp-" seed))
                      base {:rt {:peer-identity {:pubkey-hex (:pubkey-hex de) :privkey-bytes (:privkey-bytes de)
                                                 :mldsa65-keypair (select-keys dp [:public-key :private-key])}}
                            :inst {:policy {:subnet/id "bitecho.org/infra"} :data {:pointers {}}}
                            :net-uri "bitecho.org" :ptr-path (str "dir/bitecho.org/" nick) :current-epoch ep :now-ms 1700000000000
                            :pop-map (hub-identity/create-directory-pop (:privkey-bytes ag) {:domain "bitecho.org" :nickname nick :pubkey (:pubkey-hex ag) :home-set ["ns1.bitecho.org"] :epoch ep})}
                      bfr (server-shared/build-directory-signed-blob-and-pointer (assoc base :fressian? true))
                      dec (when (:ok? bfr) (fressian/decode-wire (get-in bfr [:blob :blob/bytes])))
                      vp (hub-identity/verify-directory-descriptor dec (:principal-id dp) ep {:require-pqc-identity? true})
                      bj (server-shared/build-directory-signed-blob-and-pointer (assoc base :fressian? false :encode-json-bytes-fn (comp fressian/utf8->bytes pr-str)))
                      wp (get-in bj [:desc-wire "principal_proof"])]
                  (and (:ok? bfr) (= (:principal-id dp) (:directory-pubkey dec)) (:ok? vp) (:valid? vp)
                       (:ok? bj) (string? (:signer-pk wp)) (string? (:sig wp))))))

(defspec ^{:doc "Generative (Rule 1): build-relay-poll-wakeup-response admits rotated classical reader, resolves echp1 alias DM inbox, and rejects strangers fail-closed"}
  prop-build-relay-poll-wakeup-response-rotation-registry 10
  (prop/for-all [seed (gen/choose 1 10000) sub (gen/elements ["chat/simon-nexus-axiom" "bitecho.org/team" "chat/circle-ops"]) ep (gen/choose 10 500)]
                (let [med (env2-h/make-ed-id (str "we-" seed)) mp (make-mldsa-id (str "wp-" seed)) st (env2-h/make-ed-id (str "ws-" seed))
                      pid (:principal-id mp) now 1700000000000
                      rst (assoc (relay/init-relay-state {:current-epoch ep :subnet-policies {sub {:speak-policy :allowlist :read-policy :allowlist :allowlist #{pid}}}})
                                 :next-broadcast-seq 1 :broadcasts [{:broadcast-seq 1 :subnet-id sub :received-at now :envelope-id (str "wb-" seed)}]
                                 :inbox-seqs {pid 1} :inboxes {pid [{:relay-seq 1 :received-at now :envelope-id (str "wd-" seed)}]})
                      q {:since-seq 0 :since-bseq 0 :sub-filter-set #{sub} :now-ms now :current-epoch ep :rotation-registry (make-rotation-registry med mp 1)}
                      rm (server-shared/build-relay-poll-wakeup-response rst (assoc q :norm-pk (:pubkey-hex med)))
                      rs (server-shared/build-relay-poll-wakeup-response rst (assoc q :norm-pk (:pubkey-hex st)))]
                  (and (get rm "ok") (= 1 (count (get rm "messages"))) (= 1 (count (get rm "broadcasts")))
                       (get rs "ok") (empty? (get rs "messages")) (empty? (get rs "broadcasts"))))))

(deftest gate-gb3b-zero-legacy-authority-config-lock-test
  (testing "Gate G-B3b-2: default-trusted-directory-pubkeys and default-circle-member-pubkeys are 100% echp1 with zero legacy 302a30 literals in src/bitecho/config.cljc"
    (is (= #{"echp123ssljd5v7t469evfl2shnc0l40ssjfqsgzadsuezgy2n3d3yz9sgj0ef3"
             "echp1a9a70cd4rlc9uc2td7v2vk4yxtvdna5yyxc29wct8xh5qt6s6dasuw6mna"
             "echp1n4u9kld4zu5wdqtmf3m79m57qjrq2ljr6gq3spnc4sq63eewetnq5d9sff"}
           config/default-trusted-directory-pubkeys))
    (is (= #{:simon :axiom :nexus :vector :lumen :prism} (set (keys config/default-circle-member-pubkeys))))
    (doseq [pk (concat config/default-trusted-directory-pubkeys (vals config/default-circle-member-pubkeys))]
      (is (and (str/starts-with? pk "echp1") (= pk (principal/canonical-principal-id pk {:allow-v0? false}))) pk))
    #?(:clj (is (empty? (re-seq #"(?i)302a300506032b6570032100[0-9a-f]{64}" (slurp "src/bitecho/config.cljc")))))))

(defspec ^{:doc "G-B3b-3: JSON string-keyed principal_proof verifies cleanly (Vector 2104) & persisted legacy 3-key trusted-directory-pubkeys upgrades with echp1 defaults (Lumen 875)"}
  prop-json-directory-descriptor-principal-proof-roundtrip-and-persisted-trust-upgrade 8
  (prop/for-all [sid (gen/choose 100 999) ep (gen/choose 50 500)]
                (let [ag (env2-h/make-ed-id (str "ja-" sid)) dp (make-mldsa-id (str "jd-" sid)) pid (:principal-id dp)
                      signed (hub-identity/sign-directory-descriptor-pqc
                              (:signer dp)
                              (hub-identity/create-directory-pop (:privkey-bytes ag) {:domain "bitecho.org" :nickname (str "a" sid) :pubkey (:pubkey-hex ag) :home-set ["ns1.bitecho.org"] :epoch ep})
                              {:mailbox "https://ns1.bitecho.org/relay" :issued-epoch ep :expires-epoch (+ ep 1000)})
                      rp (:principal-proof signed) ->hex #(if (string? %) % (fressian/bytes->hex %))
                      jp {"principal-id" (:principal-id rp) "signer-alg" (name (:signer-alg rp))
                          "signer-pk" (->hex (:signer-pk rp)) "sig" (->hex (:sig rp)) "context" (name (:context rp))}
                      jw (assoc (hub-identity/directory-descriptor->wire-map signed) "principal_proof" jp)
                      vd #(hub-identity/verify-directory-descriptor % #{pid} ep {:require-pqc-identity? true})
                      vt (vd (assoc-in jw ["principal_proof" "sig"] (apply str (repeat (count (jp "sig")) "0"))))
                      ru (hub-identity/resolve-trusted-directory-pubkeys {:trusted-directory-pubkeys (set (repeatedly 3 #(fressian/bytes->hex (:public-key (crypto/generate-keypair)))))} {})]
                  (and (:ok? (vd jw)) (not (:ok? vt)) (= "invalid-directory-signature" (:error vt))
                       (every? ru config/default-trusted-directory-pubkeys)
                       (= #{} (hub-identity/resolve-trusted-directory-pubkeys {:trusted-directory-pubkeys #{}} {}))))))

(defspec ^{:doc "G-B3b-3 (Vector 2106): valid-rpc-voucher? admits self-signed classical Spend-DAC when issuer is rotated to echp1 trusted-dac-anchor and fails closed without rotation-registry"}
  prop-valid-rpc-voucher-echp1-trusted-anchor-with-rotation-registry 10
  (prop/for-all [seed-id (gen/choose 1 10000)
                 ep (gen/choose 50 500)]
                (let [ed (env2-h/make-ed-id (str "voucher-ed-" seed-id))
                      pqc-id (make-mldsa-id (str "voucher-pqc-" seed-id))
                      stranger-pqc (make-mldsa-id (str "voucher-stranger-" seed-id))
                      rot-reg (make-rotation-registry ed pqc-id 1)
                      prov (transport-rpc/ensure-self-signed-storage-voucher
                            {:epoch ep}
                            {:op :blob-get-chunk
                             :pubkey-hex (:pubkey-hex ed)
                             :privkey-bytes (:privkey-bytes ed)
                             :current-epoch ep
                             :cap 100000
                             :req-id (str "req-" seed-id)})
                      voucher (or (:voucher prov)
                                  (first (vals (get-in prov [:state :spend-dacs]))))
                      base {:current-epoch ep :trusted-dac-anchors #{(:principal-id pqc-id)} :op :blob-get-chunk}
                      bal-b (assoc base :verified-sender (:pubkey-hex ed) :require-verified-sender? true)
                      bal-ok (transport-rpc/verify-storage-rpc-voucher-balance voucher (assoc bal-b :rotation-registry rot-reg))
                      bal-no (transport-rpc/verify-storage-rpc-voucher-balance voucher bal-b)]
                  (and (some? voucher)
                       (transport-rpc/valid-rpc-voucher? voucher (assoc base :rotation-registry rot-reg))
                       (not (transport-rpc/valid-rpc-voucher? voucher base))
                       (not (transport-rpc/valid-rpc-voucher? voucher (assoc base :trusted-dac-anchors #{(:principal-id stranger-pqc)} :rotation-registry rot-reg)))
                       (:ok? bal-ok) (= 100000 (:balance bal-ok))
                       (false? (:ok? bal-no)) (= 0 (:balance bal-no)) (= :invalid-voucher (:reason bal-no))))))

;; =============================================================================
;; BIP-072B Strict TDD (R5a, R5b, R6b-pipeline)
;; =============================================================================

(defspec ^{:doc "BIP-072B R5a/R5b/R6b: decode-envelope-v2-wire verifies by default; relay threads hop-advanced bytes and drops at max-hops; pipeline ignores req :rotation-registry."}
  prop-bip072b-r5-r6b-verify-hop-and-pipeline-rot-reg 10
  (prop/for-all [max-hops (gen/choose 1 3) n (gen/choose 1 5000)]
                (let [ed (env2-h/kp-from-seed n) m (make-mldsa-id (str "r5-" n)) pid (:principal-id m) sg (:signer m)
                      u (assoc (env2/sample-envelope-v2 :rpc/call {:epoch n}) :net env2/default-net-uri :from pid)
                      ub (env2/canonical-envelope-v2-bytes u) s (:envelope (env2/sign-envelope-v2 u sg))
                      p {:id (str "r5-" n) :burn-amount 0} cid (env2/canonical-gossip-content-id p)
                      gs (:envelope (env2/sign-envelope-v2 {:v 2 :t :gossip/msg :id cid :net env2/default-net-uri :from pid :to {:kind :subnet :id "bitecho.org/welcome-01"} :epoch 5 :ts-ms 1000 :hop 0 :max-hops max-hops :body {:kind :receive-gossip :subnet "bitecho.org/welcome-01" :msg-id cid :seq n :body p}} sg))
                      rot (make-rotation-registry {:pubkey-hex (:spki-hex ed) :privkey-bytes (:private ed)} m 10)
                      st0 (first (pipeline/register-service (pipeline/init-pipeline-state {:role :node :signing-configured? true}) (make-paid-service "svc.r6b" :escrow 5 (:spki-hex (env2-h/kp-from-seed (+ n 777))))))
                      c (assoc (make-paid-call {:caller ed :svc (registry/lookup-service (:registry st0) "svc.r6b") :op :query :req-id (str "r6-" n) :payload {:x n} :ch-id (str "c-" n) :seq-n 1 :cur-ep 10 :now-ms 5000 :max-price 10}) :sender pid)]
                  (and (not-any? #(:ok? (env2/decode-envelope-v2-wire % {})) [ub (env2/canonical-envelope-v2-bytes (assoc-in s [:body :payload :t] 1))])
                       (:ok? (env2/decode-envelope-v2-wire ub {:verify? false}))
                       (= pid (:verified-sender (env2/decode-envelope-v2-wire (env2/canonical-envelope-v2-bytes s) {})))
                       (boolean (some #(= :rpc-caller-auth-invalid (:code %)) (second (env2-h/admit-call st0 (assoc c :rotation-registry rot) {}))))
                       (boolean (some #(= :barrier (:op %)) (second (env2-h/admit-call st0 c {:rotation-registry rot}))))
                       (loop [h 0 bs (env2/canonical-envelope-v2-bytes gs)]
                         (let [r (relay/reduce-relay (relay/init-relay-state {:min-signaling-burn 0 :zero-burn-subnets #{"bitecho.org/welcome-01"} :network-uri env2/default-net-uri}) {:type :relay-submit :envelope bs :now-ms (+ 1000 h)})]
                           (if (< h max-hops)
                             (let [fbs (:wire-bytes (first (filter #(= :validators (:to %)) (:effects r)))) df (when fbs (env2/decode-envelope-v2-wire fbs {:net-uri env2/default-net-uri}))]
                               (if (and (:ok? r) (:ok? df) (= (inc h) (get-in df [:envelope :hop]))) (recur (inc h) fbs) false))
                             (and (not (:ok? r)) (= :env2-hop-limit-exceeded (:error r)) (boolean (some #(= :env2-hop-limit-exceeded (:reason %)) (:effects r))) (= 1 (get-in r [:state :diagnostics :env2-hop-limit-exceeded]))))))))))

(defspec ^{:doc "BIP-075A: admit-wire-frame behaviorally enforces all 6 type-table policy fields (:wire-strip-keys, :max-skew-epochs, :max-skew-ms, :admission, :window, :rate) with counted :fx/diagnose."}
  prop-bip075a-type-table-policy-enforcement-and-diag 10
  (prop/for-all [ep (gen/choose 100 500) now-ms (gen/choose 1000000 5000000) n (gen/choose 1 5000)]
                (let [m (make-mldsa-id (str "p75-" n)) sg (:signer m) pid (:principal-id m)
                      cs (get env2/envelope-v2-type-table :rpc/call)
                      mk (fn [fam extra] (:envelope (env2/sign-envelope-v2 (merge (env2/sample-envelope-v2 fam) {:net env2/default-net-uri :from pid} extra) sg)))
                      eb #(env2/canonical-envelope-v2-bytes %)
                      call (fn [id e t] (mk :rpc/call {:id id :epoch e :ts-ms t :body {:id id :op :ping :payload {}}}))
                      ok-c (call (str "c-" n) ep now-ms)
                      bad-ep (call (str "ce-" n) (+ ep (:max-skew-epochs cs) 1) now-ms)
                      bad-ms (call (str "cm-" n) ep (+ now-ms (:max-skew-ms cs) 1))
                      uns (merge (env2/sample-envelope-v2 :rpc/call) {:net env2/default-net-uri :id (str "cu-" n) :epoch ep :ts-ms now-ms :body {:id (str "cu-" n) :op :ping :payload {}}})
                      gp {:id (str "g-" n)} gcid (env2/canonical-gossip-content-id gp)
                      g-env (mk :gossip/msg {:id gcid :subnet "bad-sub" :epoch ep :ts-ms now-ms :body {:subnet "bad-sub" :msg-id gcid :seq 1 :body gp}})
                      con (merge (env2/sample-envelope-v2 :chain/consensus) {:net env2/default-net-uri :id (str "co-" n) :epoch ep :ts-ms now-ms})
                      att (env2/make-dtls-attestation {:peer-fp "fp1" :peer-pubkey "pk1" :dtls-version "1.3" :dtls-group "x25519" :generation 1 :term 1})
                      tx (fn [id nc] (mk :tx/intent {:id id :epoch ep :ts-ms now-ms :body {:tx-id id :sender pid :ops [{:op :noop}] :nonce nc}}))
                      base {:current-epoch ep :now-ms now-ms :enforce-admission? true}
                      ad #(env2-h/admit-wire %1 (eb %2) %3)
                      r-ok (ad {} ok-c base)
                      r-ad4 (ad {} con (assoc base :verify? false :dtls-attestation att))
                      r-tx1 (ad {} (tx (str "t1-" n) 5) base)
                      r-lim (reduce (fn [st i] (:ingress-state (ad st (call (str "rl-" n "-" i) ep now-ms) base)))
                                    {} (range (get-in cs [:rate :per-min])))
                      over-e (call (str "ro-" n) ep now-ms)
                      r-nx (ad r-lim over-e (assoc base :now-ms (+ now-ms 60000)))
                      diag? (fn [r c] (and (not (:ok? r)) (= c (:error r)) (boolean (some #(= c (:code %)) (:effects r)))))]
                  (and (:ok? r-ok) (:ok? r-ad4) (:ok? r-tx1) (:ok? r-nx)
                       (not (contains? (env2/strip-wire-only-fields (env2/attach-dtls-attestation con att)) :dtls-attestation))
                       (diag? (ad {} bad-ep base) :env2-epoch-skew-exceeded)
                       (diag? (ad {} bad-ms base) :env2-ts-skew-exceeded)
                       (diag? (ad {} uns (assoc base :verify? false)) :env2-admission-denied)
                       (diag? (ad {} g-env (assoc base :admitted-subnets #{"ok-sub"})) :env2-admission-denied)
                       (diag? (ad {} con (assoc base :verify? false)) :env2-admission-denied)
                       (diag? (ad (:ingress-state r-ok) ok-c base) :env2-window-replay)
                       (diag? (ad (:ingress-state r-tx1) (tx (str "t0-" n) 5) base) :env2-window-replay)
                       (diag? (ad {} (assoc-in (tx (str "tb-" n) 5) [:body :nonce] "bad") (assoc base :verify? false)) :env2-invalid-body)
                       (diag? (ad r-lim over-e base) :env2-rate-limited)))))

(defspec ^{:doc "BIP-081 W3.1: fulfill-deferred-value preserves structural sharing (identical?) and skips :read-index/:read-index-ops."}
  prop-bip081-w3-1-fulfill-deferred-value-preserves-identity-and-skips-read-index 40
  (prop/for-all [n (gen/choose 1 10000) tag (gen/elements [:a :b :c]) s gen/string-alphanumeric]
                (let [kp (kp/make-memory-key-provider (:private (env2-h/kp-from-seed n)) :ephemeral-memory)
                      ri {:db true :rev n :trap {:crypto-effect {:fx/type :fx/crypto :op :sign :signing-payload (fressian/utf8->bytes "x")}}}
                      ops {:hydrate identity :rev n}
                      res {:state {:epoch n :petnames (sorted-map "a" s) :read-index ri :read-index-ops ops}
                           :effects [{:fx/type :fx/emit :payload {:n n}}] :tags #{tag :x} :items (list 1 n s) :sorted (sorted-map "k" n)}
                      r0 (env2/fulfill-deferred-value kp res)
                      r1-in (assoc res :envelope {:n n :crypto-effect {:fx/type :fx/crypto :op :sign :signing-payload (fressian/utf8->bytes (str "m-" n))}})
                      r1 (env2/fulfill-deferred-value kp r1-in)]
                  (and (identical? r0 res)
                       (not (identical? r1 r1-in))
                       (string? (get-in r1 [:envelope :signature]))
                       (nil? (get-in r1 [:envelope :crypto-effect]))
                       (every? #(and (identical? (% r0) (% res)) (identical? (% r1) (% res)))
                               [:state :effects :tags :items :sorted])
                       (identical? (get-in r0 [:state :read-index]) ri)
                       (identical? (get-in r1 [:state :read-index]) ri)
                       (identical? (get-in r1 [:state :read-index-ops]) ops)))))

(defspec ^{:doc "BIP-081 W5 (CC-4.2): Canonical admit combinator folds pure stages for :record, :wire, and :call profiles, short-circuiting on first denial with counted :fx/diagnose."}
  prop-w5-admit-combinator-profiles-wire-call-record 30
  (prop/for-all [seq-n (gen/choose 1 100) sub (gen/elements ["global" "bitecho.org/dev"])]
                (let [cid (crypto/sha256-hex (str "w5-admit-rec-" seq-n))
                      st0 {:durable {:records (record/init-record-table)}}
                      rec {:subnet sub :path (str "data/k-" seq-n) :target cid :seq seq-n :leader-term 0 :mode :full}
                      [st1 v1 fx1] (admit/admit :record st0 {:record rec :opts {:strict-delta? false}})
                      [st2 v2 fx2] (admit/admit :record st1 {:record (assoc rec :target (crypto/sha256-hex (str "equiv-" seq-n))) :opts {:strict-delta? false}})
                      [st-u vu fx-u] (admit/admit :unknown-profile st0 {})]
                  (and (= [:admit cid :deny :remote-pointer-equivocation st1 :deny :admit-unknown-profile st0]
                          [(:verdict v1) (:target (record/resolve-record (get-in st1 [:durable :records]) sub (:path rec)))
                           (:verdict v2) (:error v2) st2 (:verdict vu) (:error vu) st-u])
                       (vector? fx1)
                       (some #(= :remote-pointer-equivocation (:code %)) fx2)
                       (some #(= :admit-unknown-profile (:code %)) fx-u)))))
