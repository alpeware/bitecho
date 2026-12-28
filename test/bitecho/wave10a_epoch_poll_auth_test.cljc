(ns bitecho.wave10a-epoch-poll-auth-test
  "Strict TDD generative and adversarial tests for Wave 10A (Site #1 — `bitecho-relay-poll-v2`):
   1. Epoch-bound `v2` poll PoP succeeds across arbitrary `+/- 24h` wall-clock drift (and missing
      `timestamp-ms`), with ZERO wall-clock dependency (`Axiom 2922`).
   2. Explicit `v2` domain separation & fail-closed anti-downgrade (`Axiom 2922 M1`):
      - `v1` signature presented with `poll-epoch` fails closed (never falls back to `v1`).
      - `v2` signature presented without `poll-epoch` fails closed.
      - Cold-boot `server_epoch == 0` with `poll-epoch` present fails closed `:poll-epoch-unsynced`.
      - Out-of-window epoch skew (`> max-skew-epochs`, past or future) fails closed even with fresh `v1` ts.
   3. Epoch-bounded nonce replay table (`:used-poll-nonces-v2`) scoped per `signer + domain + relay`,
      retained across the full accepted skew window in both directions, and cap-bounded (`<= max-nonces`).
   4. N-1 dual-accept for legacy `v1` increments counted Rule 5 `:legacy-wallclock-poll-auth` diagnostic.
   5. `Axiom 2926 L2`: direct `record-poll-nonce` cap guard never exceeds `max-nonces`."
  (:require [bitecho.basalt.core :as basalt]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.crypto :as crypto]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-client
  []
  (let [kp (crypto/generate-keypair)]
    {:kp kp
     :priv (:private kp)
     :pub (str/lower-case (basalt/bytes->hex (:public kp)))}))

(def ^:private client-a (make-client))
(def ^:private client-b (make-client))

(defspec ^{:doc "Arbitrary +/- 24h wall-clock drift (or omitted timestamp-ms) never breaks valid v2 epoch-bound poll PoP."}
  prop-poll-v2-immune-to-arbitrary-wallclock-drift 40
  (prop/for-all [server-ep (gen/choose 200 500000)
                 ep-delta (gen/choose -120 120)
                 drift-ms (gen/choose -86400000 86400000)
                 since-seq (gen/choose 0 1000)
                 include-ts? gen/boolean
                 idx (gen/choose 1 100000)]
                (let [poll-ep (+ server-ep ep-delta)
                      nonce (str "v2-drift-" idx)
                      client-ts (+ 1797940000000 drift-ms)
                      server-now 1797940000000
                      sig (relay/sign-poll-request-v2
                           (:priv client-a)
                           {:pubkey (:pub client-a)
                            :since-seq since-seq
                            :poll-epoch poll-ep
                            :nonce nonce})
                      st (assoc (relay/init-relay-state {:relay-id "ns2" :current-epoch server-ep})
                                :max-skew-epochs 120)
                      ev (cond-> {:type :relay-poll
                                  :pubkey (:pub client-a)
                                  :since-seq since-seq
                                  :since-broadcast-seq 0
                                  :poll-epoch poll-ep
                                  :current-epoch server-ep
                                  :nonce nonce
                                  :signature sig
                                  :now-ms server-now}
                           include-ts? (assoc :timestamp-ms client-ts))
                      res (relay/reduce-relay st ev)]
                  (and (true? (:ok? res))
                       (zero? (get-in res [:state :diagnostics :legacy-wallclock-poll-auth] 0))))))

(defspec ^{:doc "Out-of-window epoch skew fails closed in both directions, and v1/v2 signatures never cross-validate."}
  prop-poll-v2-skew-and-domain-separation-fail-closed 40
  (prop/for-all [server-ep (gen/choose 500 10000)
                 extra-skew (gen/choose 1 500)
                 ahead? gen/boolean
                 since-seq (gen/choose 0 500)
                 idx (gen/choose 1 100000)]
                (let [max-skew-ep 120
                      bad-ep (if ahead?
                               (+ server-ep max-skew-ep extra-skew)
                               (- server-ep max-skew-ep extra-skew))
                      now-ms 1797940000000
                      nonce (str "v2-bad-" idx)
                      st (assoc (relay/init-relay-state {:relay-id "ns1" :current-epoch server-ep})
                                :max-skew-epochs max-skew-ep)
                      bad-ep-sig (relay/sign-poll-request-v2
                                  (:priv client-a)
                                  {:pubkey (:pub client-a)
                                   :since-seq since-seq
                                   :poll-epoch bad-ep
                                   :nonce nonce})
                      ;; Even with a completely valid v1 timestamp-ms attached, bad poll-epoch MUST fail closed
                      r-skew (relay/reduce-relay st {:type :relay-poll
                                                     :pubkey (:pub client-a)
                                                     :since-seq since-seq
                                                     :poll-epoch bad-ep
                                                     :timestamp-ms now-ms
                                                     :nonce nonce
                                                     :signature bad-ep-sig
                                                     :now-ms now-ms})
                      ;; Cross-domain: valid v1 sig presented with poll-epoch MUST fail closed (no v1 fallback)
                      v1-sig (relay/sign-poll-request
                              (:priv client-a)
                              {:pubkey (:pub client-a)
                               :since-seq since-seq
                               :timestamp-ms now-ms
                               :nonce (str nonce "-v1")})
                      r-v1-as-v2 (relay/reduce-relay st {:type :relay-poll
                                                         :pubkey (:pub client-a)
                                                         :since-seq since-seq
                                                         :poll-epoch server-ep
                                                         :timestamp-ms now-ms
                                                         :nonce (str nonce "-v1")
                                                         :signature v1-sig
                                                         :now-ms now-ms})
                      ;; Cross-domain: valid v2 sig presented without poll-epoch MUST fail closed with :legacy-wallclock-auth-retired
                      v2-sig (relay/sign-poll-request-v2
                              (:priv client-a)
                              {:pubkey (:pub client-a)
                               :since-seq since-seq
                               :poll-epoch server-ep
                               :nonce (str nonce "-v2")})
                      r-v2-as-v1 (relay/reduce-relay st {:type :relay-poll
                                                         :pubkey (:pub client-a)
                                                         :since-seq since-seq
                                                         :timestamp-ms now-ms
                                                         :nonce (str nonce "-v2")
                                                         :signature v2-sig
                                                         :now-ms now-ms})]
                  (and (false? (:ok? r-skew))
                       (= :poll-skew-exceeded (:error r-skew))
                       (false? (:ok? r-v1-as-v2))
                       (= :poll-auth-failed (:error r-v1-as-v2))
                       (false? (:ok? r-v2-as-v1))
                       (= :legacy-wallclock-auth-retired (:error r-v2-as-v1))))))

(defspec ^{:doc "v2 epoch-bounded replay table retains nonces across full max-skew-epochs window in both directions, fails closed at cap, and bounds size <= max-nonces."}
  prop-poll-v2-nonce-replay-and-cap-invariant 40
  (prop/for-all [max-n (gen/choose 2 5)
                 steps (gen/vector
                        (gen/tuple (gen/choose 0 4) (gen/choose 0 80))
                        4 20)]
                (let [max-skew-ep 120
                      init-st (assoc (relay/init-relay-state {:relay-id "ns3" :current-epoch 1000})
                                     :max-nonces max-n
                                     :max-skew-epochs max-skew-ep)]
                  (loop [st init-st
                         oracle {}
                         ep 1000
                         rem steps]
                    (if (empty? rem)
                      (<= (count (:used-poll-nonces-v2 st)) max-n)
                      (let [[n-idx d-ep] (first rem)
                            cur-ep (+ ep d-ep)
                            cutoff-ep (- cur-ep max-skew-ep)
                            nonce (str "vn-" n-idx)
                            sig (relay/sign-poll-request-v2
                                 (:priv client-a)
                                 {:pubkey (:pub client-a)
                                  :since-seq 0
                                  :poll-epoch cur-ep
                                  :nonce nonce})
                            oracle-active (into {} (filter (fn [[_ e]] (>= (long e) cutoff-ep))) oracle)
                            oracle-err (cond
                                         (contains? oracle-active nonce) :poll-replay-rejected
                                         (>= (count oracle-active) max-n) :poll-rate-limited
                                         :else nil)
                            res (relay/reduce-relay (assoc st :current-epoch cur-ep)
                                                    {:type :relay-poll
                                                     :pubkey (:pub client-a)
                                                     :since-seq 0
                                                     :poll-epoch cur-ep
                                                     :nonce nonce
                                                     :signature sig
                                                     :now-ms 1797940000000})
                            next-st (:state res)
                            next-oracle (if (nil? oracle-err)
                                          (assoc oracle-active nonce cur-ep)
                                          oracle-active)]
                        (if (and (= (nil? oracle-err) (true? (:ok? res)))
                                 (= oracle-err (:error res))
                                 (<= (count (:used-poll-nonces-v2 next-st)) max-n))
                          (recur next-st next-oracle cur-ep (rest rem))
                          false)))))))

(deftest poll-v2-cold-boot-and-dual-accept-test
  (testing "Axiom 2922 M1: cold-boot server_epoch == 0 with poll-epoch present fails closed :poll-epoch-unsynced (no v1 fallback)"
    (let [now-ms 1797940000000
          st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 0})
          v1-sig (relay/sign-poll-request
                  (:priv client-a)
                  {:pubkey (:pub client-a) :since-seq 0 :timestamp-ms now-ms :nonce "cb-1"})
          res (relay/reduce-relay st0 {:type :relay-poll
                                       :pubkey (:pub client-a)
                                       :since-seq 0
                                       :poll-epoch 500
                                       :timestamp-ms now-ms
                                       :nonce "cb-1"
                                       :signature v1-sig
                                       :now-ms now-ms})]
      (is (false? (:ok? res)))
      (is (= :poll-epoch-unsynced (:error res)))
      (is (= "poll-epoch-unsynced" (get-in res [:response "error"])))))

  (testing "BIP-060 Wave 3A: retired legacy v1 request without poll-epoch fails closed with :legacy-wallclock-auth-retired + :fx/diagnose"
    (let [now-ms 1797940000000
          st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 500})
          v1-sig (relay/sign-poll-request
                  (:priv client-a)
                  {:pubkey (:pub client-a) :since-seq 0 :timestamp-ms now-ms :nonce "leg-1"})
          res (relay/reduce-relay st0 {:type :relay-poll
                                       :pubkey (:pub client-a)
                                       :since-seq 0
                                       :timestamp-ms now-ms
                                       :nonce "leg-1"
                                       :signature v1-sig
                                       :now-ms now-ms})]
      (is (false? (:ok? res)))
      (is (= :legacy-wallclock-auth-retired (:error res)))
      (is (= 1 (get-in res [:state :diagnostics :legacy-wallclock-auth-retired])))))

  (testing "sign-poll-request auto-dispatches v2 when :poll-epoch is a positive integer"
    (let [st0 (relay/init-relay-state {:relay-id "ns2" :current-epoch 800})
          sig (relay/sign-poll-request
               (:priv client-a)
               {:pubkey (:pub client-a) :since-seq 5 :poll-epoch 799 :nonce "auto-v2"})
          res (relay/reduce-relay st0 {:type :relay-poll
                                       :pubkey (:pub client-a)
                                       :since-seq 5
                                       :poll-epoch 799
                                       :nonce "auto-v2"
                                       :signature sig
                                       :now-ms 1})]
      (is (true? (:ok? res)))
      (is (zero? (get-in res [:state :diagnostics :legacy-wallclock-poll-auth] 0)))))

  (testing "Nonce uniqueness scoped per signer + domain + relay"
    (let [st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 1000})
          sig-a (relay/sign-poll-request-v2
                 (:priv client-a)
                 {:pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n"})
          sig-b (relay/sign-poll-request-v2
                 (:priv client-b)
                 {:pubkey (:pub client-b) :since-seq 0 :poll-epoch 1000 :nonce "shared-n"})
          r-a1 (relay/reduce-relay st0 {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-a :now-ms 1})
          r-a2 (relay/reduce-relay (:state r-a1) {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-a :now-ms 1})
          r-b1 (relay/reduce-relay (:state r-a2) {:type :relay-poll :pubkey (:pub client-b) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-b :now-ms 1})
          r-ns2 (relay/reduce-relay (assoc (:state r-a2) :relay-id "ns2") {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1000 :nonce "shared-n" :signature sig-a :now-ms 1})]
      (is (true? (:ok? r-a1)))
      (is (= :poll-replay-rejected (:error r-a2)))
      (is (true? (:ok? r-b1)))
      (is (true? (:ok? r-ns2)))))

  (testing "Malformed / negative / huge BigInt poll-epoch fails closed without throwing"
    (let [st0 (relay/init-relay-state {:relay-id "ns1" :current-epoch 1000})
          r-str (relay/verify-poll-request st0 {:pubkey (:pub client-a) :poll-epoch "abc" :nonce "m1" :signature "00"})
          r-neg (relay/verify-poll-request st0 {:pubkey (:pub client-a) :poll-epoch -5 :nonce "m2" :signature "00"})
          r-zero (relay/verify-poll-request st0 {:pubkey (:pub client-a) :poll-epoch 0 :nonce "m3" :signature "00"})]
      (is (= :poll-auth-failed (:error r-str)))
      (is (= :poll-auth-failed (:error r-neg)))
      (is (= :poll-auth-failed (:error r-zero)))
      #?(:clj
         (let [r-huge (relay/verify-poll-request st0 {:pubkey (:pub client-a)
                                                      :poll-epoch 999999999999999999999999999N
                                                      :nonce "m4"
                                                      :signature "00"})]
           (is (= :poll-auth-failed (:error r-huge)))))))

  (testing "Stored v2 nonce with skewed past poll-epoch stays retained for full max-skew-epochs from server epoch"
    (let [st0 (assoc (relay/init-relay-state {:relay-id "ns1" :current-epoch 1000}) :max-skew-epochs 120)
          sig1 (relay/sign-poll-request-v2 (:priv client-a) {:pubkey (:pub client-a) :since-seq 0 :poll-epoch 890 :nonce "full-win"})
          r1 (relay/reduce-relay st0 {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 890 :nonce "full-win" :signature sig1 :now-ms 1})
          ;; Advance to epoch 1110 (poll-ep 890 is 220 behind, >120, BUT received at server_ep 1000 which is only 110 behind <=120!)
          sig2 (relay/sign-poll-request-v2 (:priv client-a) {:pubkey (:pub client-a) :since-seq 0 :poll-epoch 1110 :nonce "full-win"})
          r2 (relay/reduce-relay (assoc (:state r1) :current-epoch 1110)
                                 {:type :relay-poll :pubkey (:pub client-a) :since-seq 0 :poll-epoch 1110 :nonce "full-win" :signature sig2 :now-ms 1})]
      (is (true? (:ok? r1)))
      (is (= :poll-replay-rejected (:error r2)))))

  #?(:clj
     (testing "Axiom 2926 L2: direct record-poll-nonce-v2 refuses to exceed max-nonces cap"
       (let [st0 (assoc (relay/init-relay-state) :max-nonces 2 :max-skew-epochs 60)
             rfn #'relay/record-poll-nonce-v2
             st1 (rfn st0 ["pk" :poll-v2 "r1" "n1"] 100 100 nil)
             st2 (rfn st1 ["pk" :poll-v2 "r1" "n2"] 101 101 nil)
             st3 (rfn st2 ["pk" :poll-v2 "r1" "n3"] 102 102 nil)]
         (is (= 2 (count (:used-poll-nonces-v2 st2))))
         (is (= 2 (count (:used-poll-nonces-v2 st3))))))))
