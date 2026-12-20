(ns bitecho.state.root-manifest
  "Compile-time macro carrier encoding `resources/trusted-root-anchors.edn` into a deterministic
   ASCII hex EDN envelope so standalone ClojureScript (`:advanced` Node/Browser) and JVM binaries
   always embed and verify the release-pinned `:trusted-root-anchors`."
  (:require [clojure.edn :as edn]
            [clojure.java.io :as io])
  (:import [java.nio.charset StandardCharsets]
           [java.util HexFormat]))

(defn- read-trusted-root-anchors-edn
  []
  (let [repo-rel (io/file "resources/trusted-root-anchors.edn")
        src-rel (when *file*
                  (let [f (io/file *file*)
                        p1 (some-> f .getParentFile .getParentFile .getParentFile .getParentFile)]
                    (when p1 (io/file p1 "resources/trusted-root-anchors.edn"))))
        raw (or (when-let [res (io/resource "trusted-root-anchors.edn")]
                  (slurp res))
                (when (.exists repo-rel)
                  (slurp repo-rel))
                (when (and src-rel (.exists ^java.io.File src-rel))
                  (slurp src-rel)))]
    (when-not raw
      (throw (ex-info "Missing resources/trusted-root-anchors.edn during compile-time embedding" {})))
    (let [parsed (edn/read-string raw)]
      (when-not (map? parsed)
        (throw (ex-info "resources/trusted-root-anchors.edn must evaluate to an EDN map" {})))
      parsed)))

(defmacro bundled-trusted-root-wire-literal
  "Emits a deterministic ASCII-hex wire literal wrapping canonical `pr-str` of `resources/trusted-root-anchors.edn`."
  []
  (let [m (read-trusted-root-anchors-edn)
        bs (.getBytes (pr-str m) StandardCharsets/UTF_8)
        hx (.formatHex (HexFormat/of) bs)]
    (str "__BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__:" hx ":__END_BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__")))
