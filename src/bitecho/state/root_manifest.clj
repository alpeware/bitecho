(ns bitecho.state.root-manifest
  "Compile-time macro carrier encoding `resources/trusted-root-anchors.edn` into a deterministic
   ASCII hex EDN envelope so standalone ClojureScript (`:advanced` Node/Browser) and JVM binaries
   always embed and verify the release-pinned `:trusted-root-anchors`."
  (:require [bitecho.fressian :as fressian]
            [clojure.java.io :as io])
  (:import [java.nio.charset StandardCharsets]
           [java.util HexFormat]))

(defn canonicalize-edn
  "Recursively canonicalizes maps and sets using deterministic sorted collections while
   preserving exact EDN types across builders (`Axiom seq 2681 L2`)."
  [x]
  (let [cmp #(compare (pr-str %1) (pr-str %2))]
    (cond
      (map? x)
      (into (sorted-map-by cmp)
            (map (fn [[k v]] [(canonicalize-edn k) (canonicalize-edn v)]))
            x)

      (set? x)
      (into (sorted-set-by cmp) (map canonicalize-edn) x)

      (vector? x)
      (mapv canonicalize-edn x)

      (sequential? x)
      (apply list (map canonicalize-edn x))

      :else x)))

(defn canonical-edn-pr-str
  "Deterministic `pr-str` representation independent of hash-map/hash-set ordering."
  [x]
  (binding [*print-length* nil *print-level* nil]
    (pr-str (canonicalize-edn x))))

(defn read-trusted-root-anchors-edn
  "Reads `resources/trusted-root-anchors.edn`, preferring the working-tree repo file
   over classpath resources and failing closed at compile time if both exist with diverging contents."
  []
  (let [repo-rel (io/file "resources/trusted-root-anchors.edn")
        src-rel (when *file*
                  (let [f (io/file *file*)
                        p1 (some-> f .getParentFile .getParentFile .getParentFile .getParentFile)]
                    (when p1 (io/file p1 "resources/trusted-root-anchors.edn"))))
        disk-raw (or (when (.exists repo-rel) (slurp repo-rel))
                     (when (and src-rel (.exists ^java.io.File src-rel)) (slurp src-rel)))
        cp-raw (when-let [res (io/resource "trusted-root-anchors.edn")]
                 (slurp res))
        raw (or disk-raw cp-raw)]
    (when-not raw
      (throw (ex-info "Missing resources/trusted-root-anchors.edn during compile-time embedding" {})))
    (let [parsed (fressian/read-edn-bounded raw)]
      (when-not (map? parsed)
        (throw (ex-info "resources/trusted-root-anchors.edn must evaluate to an EDN map" {})))
      (when (and disk-raw cp-raw)
        (let [cp-parsed (fressian/read-edn-bounded cp-raw)]
          (when-not (= (canonical-edn-pr-str parsed) (canonical-edn-pr-str cp-parsed))
            (throw (ex-info "Divergent resources/trusted-root-anchors.edn between disk tree and classpath"
                            {:error :divergent-trusted-root-anchors})))))
      parsed)))

(defmacro bundled-trusted-root-wire-literal
  "Emits a deterministic ASCII-hex wire literal wrapping canonical `pr-str` of `resources/trusted-root-anchors.edn`."
  []
  (let [m (read-trusted-root-anchors-edn)
        canon-txt (canonical-edn-pr-str m)
        bs (.getBytes canon-txt StandardCharsets/UTF_8)
        hx (.formatHex (HexFormat/of) bs)]
    (str "__BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__:" hx ":__END_BITECHO_TRUSTED_ROOT_" "ANCHORS_V1_HEX__")))
