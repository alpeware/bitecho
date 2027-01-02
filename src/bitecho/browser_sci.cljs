(ns bitecho.browser-sci
  "Lazy-loaded ClojureScript module bundling `bitecho.sci.sandbox` (SCI + Edamame)
   for `FEAT-BROWSER-BUNDLE-SCI-SPLIT` so initial `dist/bitecho-browser.js` stays lightweight."
  (:require [bitecho.schema :as schema]
            [bitecho.sci.sandbox :as sandbox]))

(defonce ^{:doc "Marker confirming the browser SCI runtime chunk has loaded."
           :export true}
  loaded?
  (boolean sandbox/max-repl-ast-nodes))

(defn ^:export puzzleHash
  "Direct JS-accessible SCI puzzle CID helper on the lazy SCI module."
  [puzzle-source]
  (schema/puzzle-cid puzzle-source))
