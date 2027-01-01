(ns bitecho.browser-single-transport-test
  "Strict-TDD (Rule 1, 2, 4, 5) generative & wiring tests for the browser single-transport
   gate: WebRTC DataChannel preferred (`[:conn :phase] == :open` or open `:mesh-conns` peers)
   -> HTTP relay fallback ONLY when no WebRTC transport is open."
  (:require [bitecho.shell.browser :as browser]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-phase
  (gen/elements [:idle :dialing :open :reconnecting :failed :closed]))

(def ^:private gen-role
  (gen/elements [:primary :secondary nil]))

(def ^:private gen-open-mesh-peers
  (gen/elements [0 1 2 6]))

(defspec ^{:doc "Property: WebRTC open (:conn-phase :open or open-mesh-peers > 0) pauses HTTP polling after at most 1 boot catch-up poll; non-open enables HTTP fallback; :secondary never polls; open -> non-open emits :webrtc-to-http-fallback diagnose."}
  prop-browser-single-transport-gate 50
  (prop/for-all [steps (gen/vector (gen/tuple gen-phase gen-open-mesh-peers gen-role) 1 25)]
                (loop [remaining steps
                       st nil
                       open-polls-after-boot 0]
                  (if (empty? remaining)
                    (zero? open-polls-after-boot)
                    (let [[phase open-peers role] (first remaining)
                          webrtc-open? (or (= :open phase) (pos? (long open-peers)))
                          prev-open? (boolean (:last-webrtc-open? st))
                          prev-boot-done? (boolean (:boot-catchup-done? st))
                          res (browser/should-poll-http-relay? st {:conn-phase phase
                                                                   :open-mesh-peers open-peers
                                                                   :instance-role role})
                          poll? (:poll? res)
                          diag (:diagnose res)
                          secondary-ok? (if (= :secondary role) (false? poll?) true)
                          fallback-ok? (if (and (not= :secondary role) (not webrtc-open?)) (true? poll?) true)
                          diag-ok? (if (and (not= :secondary role) prev-open? (not webrtc-open?))
                                     (= :webrtc-to-http-fallback (:reason diag))
                                     (nil? diag))
                          extra-open-poll (if (and webrtc-open? prev-boot-done? poll?) 1 0)]
                      (if (and secondary-ok? fallback-ok? diag-ok?)
                        (recur (rest remaining) (:next-state res) (+ open-polls-after-boot extra-open-poll))
                        false))))))

(deftest test-browser-main-wires-single-transport-poll-gate
  (testing "browser_main.cljs poll-tick! routes through pure browser/should-poll-http-relay? using [:conn :phase] and :mesh-conns"
    (let [src (slurp "src/bitecho/browser_main.cljs")
          start-idx (str/index-of src "poll-tick!")
          end-idx (when start-idx (str/index-of src "(defn- get-peers-status-view" start-idx))
          body (when start-idx (subs src start-idx (or end-idx (min (count src) (+ start-idx 4000)))))]
      (is (string? body) "poll-tick! block must exist in browser_main.cljs")
      (is (str/includes? body "browser/should-poll-http-relay?")
          "poll-tick! must delegate single-transport decision to pure browser/should-poll-http-relay?")
      (is (str/includes? body "[:conn :phase]")
          "poll-tick! must pass single-authority [:conn :phase] into should-poll-http-relay?")
      (is (str/includes? body "summarize-mesh-diagnostics")
          "poll-tick! must pass open :mesh-conns peer count into should-poll-http-relay?")
      (is (str/includes? body ":webrtc-to-http-fallback")
          "browser_main.cljs must emit/count :webrtc-to-http-fallback diagnose when falling back from WebRTC"))))
