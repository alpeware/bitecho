(ns bitecho.matrix-v3-15-anchor-cold-blob-hydration-test
  "Strict TDD tests for MATRIX-V3-15:
   1. Pure `core.infra/pointer-requires-target-blob-hydration?` covers `subnet/policy`,
      `anchor/*`, and `:anchor`/`:cert`/`:acme-key-auth`/`:dac` proofs (matching `core.subnet:877-881`),
      returning false for tombstones (`:pointer/target nil`) and ordinary paths.
   2. `full_node_main.cljs` POST `/artifact/v1/pointer` wires `pointer-requires-target-blob-hydration?`
      and hydrates both target and previous anchor blob before `submit-subnet-event!`."
  (:require [bitecho.core.infra :as core-infra]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private gen-cid
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (seq "0123456789abcdef")) 64)))

(def ^:private gen-child-slug
  (gen/fmap #(str "anchor/bitecho.org/" %)
            (gen/not-empty gen/string-alphanumeric)))

(defspec ^{:doc "MATRIX-V3-15: pointer-requires-target-blob-hydration? returns true for subnet/policy, anchor/*, and blob-validated proof types; false for tombstones and ordinary paths."}
  prop-pointer-requires-target-blob-hydration 40
  (prop/for-all [cid gen-cid
                 anc-path gen-child-slug
                 ord-slug (gen/not-empty gen/string-alphanumeric)
                 blob-ptype (gen/elements [:anchor :cert :acme-key-auth :dac])]
                (let [policy-ptr {:pointer/path "subnet/policy" :pointer/target cid :pointer/proof {:proof/type :quorum}}
                      anc-ptr {:pointer/path anc-path :pointer/target cid :pointer/proof {:proof/type :self}}
                      ptype-ptr {:pointer/path (str "docs/" ord-slug) :pointer/target cid :pointer/proof {:proof/type blob-ptype}}
                      tomb-anc {:pointer/path anc-path :pointer/target nil :pointer/proof {:proof/type :anchor}}
                      ord-ptr {:pointer/path (str "docs/" ord-slug) :pointer/target cid :pointer/proof {:proof/type :self}}]
                  (and (true? (core-infra/pointer-requires-target-blob-hydration? policy-ptr))
                       (true? (core-infra/pointer-requires-target-blob-hydration? anc-ptr))
                       (true? (core-infra/pointer-requires-target-blob-hydration? ptype-ptr))
                       (false? (core-infra/pointer-requires-target-blob-hydration? tomb-anc))
                       (false? (core-infra/pointer-requires-target-blob-hydration? ord-ptr))))))

(deftest test-full-node-and-jvm-http-hydrate-anchor-cold-blobs-before-submit
  (let [node-src (slurp "src/bitecho/full_node_main.cljs")
        jvm-src (slurp "src/bitecho/shell/http.clj")]
    (is (str/includes? node-src "core-infra/pointer-requires-target-blob-hydration?")
        "full_node_main.cljs POST /artifact/v1/pointer must hydrate cold blobs for anchor/* and blob-validated pointers")
    (is (not (str/includes? node-src "(if (and (= \"subnet/policy\" (:pointer/path ptr))"))
        "full_node_main.cljs must not restrict cold-blob pre-hydration solely to subnet/policy")
    (let [ctx-src (slurp "src/bitecho/rpc/server_ctx.cljc")]
      (is (str/includes? jvm-src "core-infra/pointer-requires-target-blob-hydration?")
          "shell/http.clj must pre-hydrate cold blobs on HTTP POST /artifact/v1/pointer")
      (is (str/includes? ctx-src "core-infra/pointer-requires-target-blob-hydration?")
          "rpc/server_ctx.cljc must pre-hydrate cold blobs on RPC :pointer-put (M2 parity)"))))
