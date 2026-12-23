(ns bitecho.bug-escrow-verdict-replay-binding-test
  "Strict-TDD tests for `BUG-ESCROW-VERDICT-REPLAY-BINDING` (`MILESTONE-TESTNET` P0):
   Verifies that escrow verdicts bind `escrow_id` (plus `deliverable_hash` and verdict
   label) into canonical signed verdict payloads (`bitecho-escrow-verdict-v1|...`),
   and that both SCI sandbox verification (`verify-escrow-verdict` / `verify-verdict`)
   and `:assert-verdict` settlement conditions reject cross-escrow \"PASS\" replays,
   bare \"PASS\" signatures, \"FAIL\" verdicts, delimiter injection, and blank escrow IDs
   fail closed across JVM and CLJS."
  (:require #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            #?(:clj [clojure.test.check.clojure-test :refer [defspec]]
               :cljs [clojure.test.check.clojure-test :refer-macros [defspec]])
            [bitecho.basalt.core :as basalt]
            [bitecho.crypto :as crypto]
            [bitecho.economy.escrow :as escrow]
            [bitecho.economy.puzzle]
            [bitecho.economy.puzzle-ops :as puzzle]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.persistence :as hub-pers]
            [clojure.string :as str]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- gen-test-party
  [label]
  (let [seed (crypto/sha256 (fressian/utf8->bytes (str "bug-escrow-verdict|" label)))
        kp (crypto/generate-keypair seed)]
    {:pubkey-hex (str/lower-case (basalt/bytes->hex (:public-key kp)))
     :privkey-bytes (:private-key kp)}))

(defn- sample-dhash
  [label]
  (str/lower-case (basalt/bytes->hex (crypto/sha256 (fressian/utf8->bytes (str "deliverable|" label))))))

(deftest canonical-escrow-verdict-binding-and-fail-closed-test
  (let [verifier (gen-test-party "verifier-1")
        other-verifier (gen-test-party "verifier-other")
        eid-a "a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff00"
        eid-b "ffeeddccbbaa9988776655443322110009f8e7d6c5b4a39281706f5e4d3c2b1a"
        dhash-1 (sample-dhash "artifact-1")
        dhash-2 (sample-dhash "artifact-2")
        sig-a (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash-1 "PASS")
        sig-a-no-dhash (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a "PASS")
        sig-a-fail (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash-1 "FAIL")
        bare-pass-sig (let [sig (crypto/sign (:privkey-bytes verifier) (fressian/utf8->bytes "PASS"))]
                        (if (string? sig) (str/lower-case sig) (str/lower-case (basalt/bytes->hex sig))))]
    (testing "Canonical verdict string embeds version domain, normalized escrow-id, deliverable-hash, and verdict"
      (is (= (str "bitecho-escrow-verdict-v1|" eid-a "|" dhash-1 "|PASS")
             (escrow/canonical-escrow-verdict-str (str "  " (str/upper-case eid-a) " ")
                                                  (str/upper-case dhash-1)
                                                  :pass)))
      (is (= (str "bitecho-escrow-verdict-v1|" eid-a "||PASS")
             (escrow/canonical-escrow-verdict-str eid-a "PASS"))))

    (testing "Valid escrow-bound PASS verdict verifies cleanly ONLY for exact escrow, deliverable, verdict, and signer"
      (is (string? sig-a))
      (is (true? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-1 "PASS" sig-a)))
      (is (true? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a "PASS" sig-a-no-dhash)))
      ;; Cross-escrow PASS replay MUST fail closed
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-b dhash-1 "PASS" sig-a)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-b "PASS" sig-a-no-dhash)))
      ;; Bare "PASS" signature (without escrow-id binding) MUST fail closed
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-1 "PASS" bare-pass-sig)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a "PASS" bare-pass-sig)))
      ;; Deliverable mismatch MUST fail closed
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-2 "PASS" sig-a)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a "" "PASS" sig-a)))
      ;; FAIL verdict cannot settle PASS check; wrong signer rejected
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) eid-a dhash-1 "PASS" sig-a-fail)))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex other-verifier) eid-a dhash-1 "PASS" sig-a))))

    (testing "Fail-closed rejection on blank escrow-id, blank verdict, or delimiter smuggling"
      (is (nil? (escrow/canonical-escrow-verdict-str "" dhash-1 "PASS")))
      (is (nil? (escrow/canonical-escrow-verdict-str "   " dhash-1 "PASS")))
      (is (nil? (escrow/canonical-escrow-verdict-str nil dhash-1 "PASS")))
      (is (nil? (escrow/canonical-escrow-verdict-str eid-a dhash-1 "")))
      (is (nil? (escrow/canonical-escrow-verdict-str (str eid-a "|extra") dhash-1 "PASS")))
      (is (nil? (escrow/canonical-escrow-verdict-str eid-a (str dhash-1 "|extra") "PASS")))
      (is (nil? (escrow/canonical-escrow-verdict-str eid-a dhash-1 "PASS|extra")))
      (is (nil? (escrow/canonical-escrow-verdict-str (str eid-a "\nfoo") dhash-1 "PASS")))
      (is (nil? (escrow/sign-escrow-verdict (:privkey-bytes verifier) "" dhash-1 "PASS")))
      (is (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex verifier) "" dhash-1 "PASS" bare-pass-sig))))))

(deftest sci-puzzle-verdict-sandbox-and-assert-verdict-replay-protection-test
  (let [payer (gen-test-party "payer")
        receiver (gen-test-party "receiver")
        verifier (gen-test-party "verifier-sci")
        eid-a "escrow-verdict-a-001"
        eid-b "escrow-verdict-b-002"
        dhash (sample-dhash "sci-deliverable")
        sig-a-pass (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash "PASS")
        sig-a-fail (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash "FAIL")
        bare-pass-sig (let [sig (crypto/sign (:privkey-bytes verifier) (fressian/utf8->bytes "PASS"))]
                        (if (string? sig) (str/lower-case sig) (str/lower-case (basalt/bytes->hex sig))))
        sandbox-puzzle-src (str "(if (verify-escrow-verdict " (pr-str (:pubkey-hex verifier)) " (:sig solution))\n"
                                "  [{:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]\n"
                                "  [])")
        cond-puzzle-src (str "[{:type :assert-verdict\n"
                             "   :pubkey " (pr-str (:pubkey-hex verifier)) "\n"
                             "   :verdict (:verdict solution)\n"
                             "   :signature (:sig solution)}\n"
                             " {:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]")
        refund-cond-src (str "[{:type :assert-verdict\n"
                             "   :pubkey " (pr-str (:pubkey-hex verifier)) "\n"
                             "   :expected-verdict \"FAIL\"\n"
                             "   :verdict (:verdict solution)\n"
                             "   :signature (:sig solution)}\n"
                             " {:type :refund :receiver (:payer escrow) :amount (:amount escrow)}]")
        base-env {:payer (:pubkey-hex payer)
                  :receiver (:pubkey-hex receiver)
                  :amount 1000
                  :deliverable-hash dhash
                  :epoch 15}]
    (testing "SCI sandbox verify-escrow-verdict settles escrow A cleanly and blocks replay on escrow B, FAIL, bare PASS, and nil escrow-id"
      (let [res-a (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-pass} (assoc base-env :escrow-id eid-a))
            replay-b (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-pass} (assoc base-env :escrow-id eid-b))
            fail-res (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-fail} (assoc base-env :escrow-id eid-a))
            bare-res (puzzle/eval-puzzle sandbox-puzzle-src {:sig bare-pass-sig} (assoc base-env :escrow-id eid-a))
            no-eid-res (puzzle/eval-puzzle sandbox-puzzle-src {:sig sig-a-pass} base-env)
            explicit-mismatch-src (str "(if (verify-verdict " (pr-str (:pubkey-hex verifier)) " "
                                       (pr-str eid-a) " \"PASS\" (:sig solution))\n"
                                       "  [{:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]\n"
                                       "  [])")
            mismatch-res (puzzle/eval-puzzle explicit-mismatch-src {:sig sig-a-pass} (assoc base-env :escrow-id eid-b))]
        (is (true? (:valid? res-a)) (pr-str res-a))
        (is (= [{:type :release :receiver (:pubkey-hex receiver) :amount 1000}] (:conditions res-a)))
        (is (false? (:valid? replay-b)))
        (is (false? (:valid? fail-res)))
        (is (false? (:valid? bare-res)))
        (is (false? (:valid? no-eid-res)))
        (is (false? (:valid? mismatch-res)))))

    (testing ":assert-verdict condition enforces bound escrow-id, deliverable-hash, and PASS default (even if signed FAIL submitted)"
      (let [ok-res (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig sig-a-pass} (assoc base-env :escrow-id eid-a))
            replay-b (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig sig-a-pass} (assoc base-env :escrow-id eid-b))
            fail-swap (puzzle/eval-puzzle cond-puzzle-src {:verdict "FAIL" :sig sig-a-fail} (assoc base-env :escrow-id eid-a))
            bare-res (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig bare-pass-sig} (assoc base-env :escrow-id eid-a))
            no-eid-res (puzzle/eval-puzzle cond-puzzle-src {:verdict "PASS" :sig sig-a-pass} base-env)
            refund-ok (puzzle/eval-puzzle refund-cond-src {:verdict "FAIL" :sig sig-a-fail} (assoc base-env :escrow-id eid-a))
            refund-replay-b (puzzle/eval-puzzle refund-cond-src {:verdict "FAIL" :sig sig-a-fail} (assoc base-env :escrow-id eid-b))]
        (is (true? (:valid? ok-res)) (pr-str ok-res))
        (is (false? (:valid? replay-b)))
        (is (= :invalid-verdict-condition (:error replay-b)))
        (is (false? (:valid? fail-swap)))
        (is (= :invalid-verdict-condition (:error fail-swap)))
        (is (false? (:valid? bare-res)))
        (is (= :invalid-verdict-condition (:error bare-res)))
        (is (false? (:valid? no-eid-res)))
        (is (= :invalid-verdict-condition (:error no-eid-res)))
        (is (true? (:valid? refund-ok)) (pr-str refund-ok))
        (is (false? (:valid? refund-replay-b)))
        (is (= :invalid-verdict-condition (:error refund-replay-b)))))

    (testing "eval-bounty-escrow-settlement forwards :escrow-id and :deliverable-hash to bind verdict checks"
      (let [settle-ok (escrow/eval-bounty-escrow-settlement
                       cond-puzzle-src
                       {:escrow-id eid-a
                        :deliverable-hash dhash
                        :amount-ech 1000
                        :claimant-pubkey (:pubkey-hex receiver)
                        :current-epoch 15
                        :solution {:verdict "PASS" :sig sig-a-pass}})
            settle-replay (escrow/eval-bounty-escrow-settlement
                           cond-puzzle-src
                           {:escrow-id eid-b
                            :deliverable-hash dhash
                            :amount-ech 1000
                            :claimant-pubkey (:pubkey-hex receiver)
                            :current-epoch 15
                            :solution {:verdict "PASS" :sig sig-a-pass}})]
        (is (true? (:ok? settle-ok)) (pr-str settle-ok))
        (is (= 995 (:payout-ech settle-ok)))
        (is (= 5 (:take-burned-ech settle-ok)))
        (is (false? (:ok? settle-replay)))
        (is (= :invalid-verdict-condition (:error settle-replay)))))))

(deftest light-node-release-intent-verdict-replay-binding-test
  (let [payer (gen-test-party "ln-payer")
        receiver (gen-test-party "ln-receiver")
        verifier (gen-test-party "ln-verifier")
        eid-a "ln-escrow-alpha"
        eid-b "ln-escrow-beta"
        dhash (sample-dhash "ln-artifact")
        puzzle-src (str "[{:type :assert-verdict\n"
                        "   :pubkey " (pr-str (:pubkey-hex verifier)) "\n"
                        "   :signature (:sig solution)}\n"
                        " {:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]")
        puzzle-cid (puzzle/puzzle-cid puzzle-src)
        sig-a (escrow/sign-escrow-verdict (:privkey-bytes verifier) eid-a dhash "PASS")
        mk-state (fn [eid]
                   (-> (hub-pers/init-light-state {:pubkey (:pubkey-hex receiver)} {:epoch 20})
                       (assoc :finalized-epoch 20
                              :escrows {eid {:escrow-id eid
                                             :payer (:pubkey-hex payer)
                                             :receiver (:pubkey-hex receiver)
                                             :amount 500
                                             :deliverable-hash dhash
                                             :puzzle-hash puzzle-cid
                                             :puzzle-source puzzle-src
                                             :created-epoch 10
                                             :expires-epoch 50
                                             :status :locked}})))
        res-a (hub-dispatch/handle-command
               (mk-state eid-a)
               {"cmd" "release-intent"
                "escrow_id" eid-a
                "puzzle_source" puzzle-src
                "solution" (pr-str {:sig sig-a})}
               (:privkey-bytes receiver))
        res-b-replay (hub-dispatch/handle-command
                      (mk-state eid-b)
                      {"cmd" "release-intent"
                       "escrow_id" eid-b
                       "puzzle_source" puzzle-src
                       "solution" (pr-str {:sig sig-a})}
                      (:privkey-bytes receiver))]
    (testing "release-intent accepts valid escrow-A PASS verdict and rejects cross-escrow replay on escrow-B"
      (is (true? (get-in res-a [:response "ok"])) (pr-str (:response res-a)))
      (is (= 1 (count (:net-envelopes res-a))))
      (is (false? (get-in res-b-replay [:response "ok"])) (pr-str (:response res-b-replay)))
      (is (empty? (:net-envelopes res-b-replay))))))

(defspec ^{:doc "Property: Escrow-bound PASS verdict signatures verify exclusively for matching escrow-id + deliverable-hash and fail closed against cross-escrow replay."}
  prop-escrow-verdict-replay-binding-invariant
  40
  (prop/for-all [raw-eid-a (gen/not-empty gen/string-alphanumeric)
                 raw-eid-b (gen/not-empty gen/string-alphanumeric)
                 raw-dhash (gen/fmap #(apply str %) (gen/vector (gen/elements [\0 \1 \2 \3 \4 \5 \6 \7 \8 \9 \a \b \c \d \e \f]) 64))
                 seed-int gen/nat]
                (let [eid-a (str "ea-" (str/lower-case raw-eid-a))
                      eid-b (str "eb-" (str/lower-case raw-eid-b))
                      party-v (gen-test-party (str "prop-v-" seed-int))
                      party-recv (gen-test-party (str "prop-r-" seed-int))
                      sig-a (escrow/sign-escrow-verdict (:privkey-bytes party-v) eid-a raw-dhash "PASS")
                      puzzle-src (str "[{:type :assert-verdict :pubkey " (pr-str (:pubkey-hex party-v)) " :signature (:sig solution)}"
                                      " {:type :release :receiver (:receiver escrow) :amount (:amount escrow)}]")
                      ok-eval (puzzle/eval-puzzle puzzle-src {:sig sig-a} {:escrow-id eid-a
                                                                           :deliverable-hash raw-dhash
                                                                           :receiver (:pubkey-hex party-recv)
                                                                           :amount 100
                                                                           :epoch 1})
                      replay-eval (puzzle/eval-puzzle puzzle-src {:sig sig-a} {:escrow-id eid-b
                                                                               :deliverable-hash raw-dhash
                                                                               :receiver (:pubkey-hex party-recv)
                                                                               :amount 100
                                                                               :epoch 1})]
                  (and (not= eid-a eid-b)
                       (true? (escrow/verify-escrow-verdict-sig (:pubkey-hex party-v) eid-a raw-dhash "PASS" sig-a))
                       (false? (escrow/verify-escrow-verdict-sig (:pubkey-hex party-v) eid-b raw-dhash "PASS" sig-a))
                       (true? (:valid? ok-eval))
                       (false? (:valid? replay-eval))
                       (= :invalid-verdict-condition (:error replay-eval))))))
