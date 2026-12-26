(ns bitecho.wave22c-browser-helpers-dedup-test
  "Wave 22C (Northstar S2/S6 payback): static ratchets confirming browser_main.cljs
   single-sources IndexedDB keystore open/put, node-state persistence, node-atom
   resolution, node-not-initialized promises, hub command commit flow, P2P ICE
   signaling commands, and WebAuthn Stage-1 diagnostic formatting with zero new atoms."
  (:require [bitecho.shell.browser :as browser]
            #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]))

(deftest browser-sanitize-and-persist-contract-test
  (testing "shell/browser sanitize-state-for-persistence stays pure and strips secret key material"
    (let [sanitized (browser/sanitize-state-for-persistence
                     {:peer-id "p1"
                      :pubkey "pk1"
                      :keypair {:private-key "SECRET" :public-key "pk1"}
                      :live-mldsa65 {:sk "SECRET"}})]
      (is (= "p1" (:peer-id sanitized)))
      (is (nil? (get-in sanitized [:keypair :private-key])))
      (is (nil? (:live-mldsa65 sanitized))))))

#?(:clj
   (deftest wave22c-browser-main-dedup-static-ratchet-test
     (testing "Wave 22C ratchet: atom ceilings hold and duplicated blocks stay single-sourced"
       (let [bm (slurp (io/file "src/bitecho/browser_main.cljs"))
             sb (slurp (io/file "src/bitecho/shell/browser.cljc"))]
         ;; Atom ceilings unchanged
         (is (<= (count (re-seq #"\(atom\b" bm)) 2))
         (is (<= (count (re-seq #"\(atom\b" sb)) 1))
         ;; IndexedDB bitecho-keystore open/upgrade/put single-sourced
         (is (str/includes? bm "(defn- open-keystore-idb!"))
         (is (str/includes? bm "(defn- put-keystore-idb!"))
         (is (= 1 (count (re-seq #"\(def \^:private keystore-idb-name \"bitecho-keystore\"\)" bm))))
         (is (zero? (count (re-seq #"\"open\"\) idb \"bitecho-keystore\"" bm))))
         ;; persist-node-state! + persist-na! replace all direct persist+sanitize call sites (>= 23 combined)
         (is (str/includes? bm "(defn- persist-node-state!"))
         (is (<= (count (re-seq #"\(browser/persist-state! \(browser/sanitize-state-for-persistence\b" bm)) 1))
         (is (>= (+ (count (re-seq #"\(persist-node-state! " bm))
                    (count (re-seq #"\(persist-na! " bm)))
                 23))
         ;; resolve-node-atom + with-opts-node replace all 13 duplicate lookup expressions
         (is (str/includes? bm "(defn- resolve-node-atom"))
         (is (or (= 1 (count (re-seq #"\(or \(:node-atom opts-clj\) \(get opts-clj \"nodeAtom\"\) @active-node-atom\)" bm)))
                 (= 1 (count (re-seq #"\(or \(browser/kget opts-clj :node-atom \"nodeAtom\"\) @active-node-atom\)" bm)))))
         (is (>= (+ (count (re-seq #"\(resolve-node-atom opts-clj\)" bm))
                    (count (re-seq #"\(with-opts-node " bm)))
                 13))
         ;; node-not-initialized-promise + with-opts-node collapse all resolved error promise sites
         (is (str/includes? bm "(defn- node-not-initialized-promise"))
         (is (>= (+ (count (re-seq #"\(node-not-initialized-promise" bm))
                    (count (re-seq #"\(with-opts-node " bm)))
                 12))
         (is (= 1 (count (re-seq #"\(js/Promise\.resolve #js \{(?:\"ok\"|:ok) false (?:\"error\"|:error) \"node-not-initialized\"\}" bm))))
         ;; commit-hub-cmd-res! (5 callers after p2p-offer/p2p-answer share run-p2p-signal-cmd!) + apply-and-format-webauthn-result!
         (is (str/includes? bm "(defn- commit-hub-cmd-res!"))
         (is (= 5 (count (re-seq #"\(commit-hub-cmd-res! na cmd-res" bm))))
         (is (str/includes? bm "(defn- run-p2p-signal-cmd!"))
         (is (= 1 (count (re-seq #"\(run-p2p-signal-cmd! \"p2p-offer\"" bm))))
         (is (= 1 (count (re-seq #"\(run-p2p-signal-cmd! \"p2p-answer\"" bm))))
         (is (str/includes? bm "(defn- apply-and-format-webauthn-result!"))
         (is (= 2 (count (re-seq #"\(apply-and-format-webauthn-result! res\)" bm))))))))
