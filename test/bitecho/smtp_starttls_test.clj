(ns bitecho.smtp-starttls-test
  "Strict-TDD (Rule 1) generative & contract tests for inbound SMTP STARTTLS
   fail-closed capability advertisement, Node.js TLSSocket upgrade wiring in
   `full_node_main.cljs`, and dual `.eml` + `mail/*` pointer delivery."
  (:require [bitecho.core.infra :as core-infra]
            [bitecho.core.protocol.smtp :as smtp]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-domain
  (gen/elements ["bitecho.org" "devnet.bitecho.org" "mail.example.org"]))

(def ^:private gen-helo
  (gen/elements ["mail-ot1-f41.google.com" "mx.example.com" "client.local"]))

(defspec ^{:doc "Property: EHLO advertises 250-STARTTLS and accepts STARTTLS iff :tls-capable? is true."}
  prop-smtp-starttls-capability-fail-closed 40
  (prop/for-all [tls-capable? gen/boolean
                 domain gen-domain
                 helo gen-helo]
                (let [s0 (:state (smtp/greeting (smtp/init-session {:domain domain
                                                                    :allowed-recipients #{(str "@" domain)}
                                                                    :tls-capable? tls-capable?})))
                      ehlo1 (smtp/handle-smtp-line s0 (str "EHLO " helo))
                      s1 (:state ehlo1)
                      advertises-starttls? (boolean (some #(= "250-STARTTLS" %) (:responses ehlo1)))
                      stls1 (smtp/handle-smtp-line s1 "STARTTLS")
                      s2 (:state stls1)]
                  (if tls-capable?
                    (let [ehlo2 (smtp/handle-smtp-line s2 (str "EHLO " helo))
                          stls2 (smtp/handle-smtp-line (:state ehlo2) "STARTTLS")]
                      (and advertises-starttls?
                           (= ["220 2.0.0 Ready to start TLS"] (:responses stls1))
                           (boolean (some #(= :starttls (:type %)) (:effects stls1)))
                           (true? (:tls-active? s2))
                           (nil? (:helo s2))
                           (not (some #(= "250-STARTTLS" %) (:responses ehlo2)))
                           (some #(str/starts-with? % "503 ") (:responses stls2))
                           (boolean (some #(= :smtp-tls-already-active (:reason %)) (:effects stls2)))))
                    (and (not advertises-starttls?)
                         (some #(str/starts-with? % "454 ") (:responses stls1))
                         (not (some #(= :starttls (:type %)) (:effects stls1)))
                         (false? (:tls-active? s2))
                         (boolean (some #(= :smtp-starttls-unavailable (:reason %)) (:effects stls1))))))))

(deftest test-full-node-smtp-starttls-wiring
  (testing "full_node_main.cljs wires :tls-ctx-atom, :tls-capable?, node:tls TLSSocket upgrade, and Rule-5 diagnose"
    (let [src (slurp "src/bitecho/full_node_main.cljs")
          start-idx (str/index-of src "(defn- fn-start-smtp-server!")
          end-idx (when start-idx (str/index-of src "(defn- get-validator-writer-atom" start-idx))
          body (when (and start-idx end-idx) (subs src start-idx end-idx))]
      (is (string? body) "start-smtp-server! body must be present")
      (is (str/includes? body ":tls-ctx-atom")
          "start-smtp-server! must read live ACME TLS context from (:tls-ctx-atom rt)")
      (is (str/includes? body ":tls-capable?")
          "start-smtp-server! must pass :tls-capable? to smtp-proto/init-session")
      (is (str/includes? body ":starttls")
          "start-smtp-server! must handle {:type :starttls} effects from smtp-proto/handle-smtp-line")
      (is (str/includes? body "TLSSocket")
          "start-smtp-server! must upgrade the socket via node:tls TLSSocket")
      (is (str/includes? body ":smtp-starttls-upgrade-failed")
          "start-smtp-server! must emit counted :diagnose :smtp-starttls-upgrade-failed on upgrade error"))))

(deftest test-deliver-smtp-mail-writes-eml-and-mail-pointer
  (testing "deliver-smtp-mail! writes .eml + publishes mail/* pointer with leader-term & default-infra-policy permits anchors"
    (let [src (slurp "src/bitecho/full_node_main.cljs")
          d-start (str/index-of src "(defn- deliver-smtp-mail!")
          d-end (when d-start (str/index-of src "(defn- fn-start-smtp-server!" d-start))
          d-body (when (and d-start d-end) (subs src d-start d-end))
          anchor-pk "302a300506032b6570032100cd5be4b2c2f08ac78178db2e8f7d57ea3e01b09373a18a15c17f64294033ce3a"
          pol (core-infra/default-infra-policy {:trust-anchors #{anchor-pk}})
          mail-rule (first (filter #(= "mail/*" (:pattern %)) (:subnet/path-acl pol)))]
      (is (and (string? d-body)
               (str/includes? d-body "atomic-write-file-async!")
               (str/includes? d-body "\"mail/\"")))
      (is (str/includes? d-body ":pointer/leader-term 1")
          "deliver-smtp-mail! must set :pointer/leader-term 1 on mail/* pointers")
      (is (some? mail-rule) "default-infra-policy must include mail/* ACL rule")
      (is (= :allowlist (get-in mail-rule [:principal :type])))
      (is (contains? (get-in mail-rule [:principal :signers]) anchor-pk)))))
