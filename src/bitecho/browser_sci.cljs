(ns bitecho.browser-sci
  "Lazy-loaded ClojureScript module bundling `bitecho.economy.puzzle` (SCI + Edamame)
   for `FEAT-BROWSER-BUNDLE-SCI-SPLIT` so initial `dist/bitecho-browser.js` stays lightweight."
  (:require [bitecho.economy.puzzle :as puzzle]
            [bitecho.transport.sci-repl]))

(defonce ^{:doc "Marker confirming the browser SCI runtime chunk has loaded."
           :export true}
  loaded?
  true)

(defn ^:export puzzleHash
  "Direct JS-accessible SCI puzzle CID helper on the lazy SCI module."
  [puzzle-source]
  (puzzle/puzzle-cid puzzle-source))
