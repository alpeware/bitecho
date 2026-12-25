(ns bitecho.wave14c-event-and-inventory-hardening-test
  "Wave 14C hardening & inventory verification:
   - Safe bounded integer parsing, string length caps, and candidate list bounds/validation
     in `bitecho.browser-cli/normalize-browser-event` (closes Axiom 2964 L1/L2).
   - Documented per-shell executor registry `bitecho.shell.light-node-shared/known-external-wire-effects`
     (closes Axiom 2962 L3).
   - Form-parsed inventory over ALL `(ln-shared/handle-serve-line! ...)` call sites across
     `src/bitecho/node_main.cljs` and `src/bitecho/shell/light_node.clj` ensuring every `io` map
     wires `:fetch-keybox-bundle!` as a real top-level map key (closes Axiom 2962 L1)."
  (:require #?(:clj [clojure.java.io :as io])
            #?(:clj [clojure.string :as str])
            #?(:clj [clojure.test :refer [deftest is testing]]
               :cljs [cljs.test :refer-macros [deftest is testing]])
            [bitecho.browser-cli :as browser-cli]
            [bitecho.shell.light-node-shared :as ln-shared]
            [clojure.test.check.clojure-test :refer [defspec]]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(def ^:private max-safe-int 9007199254740991)

(def ^:private gen-hostile-int
  (gen/one-of
   [(gen/return nil)
    (gen/return 0)
    (gen/return -1)
    (gen/return -999999)
    (gen/return 1.5)
    (gen/return max-safe-int)
    (gen/return (inc max-safe-int))
    (gen/return "0")
    (gen/return "42")
    (gen/return "2abc")
    (gen/return "-5")
    (gen/return "")
    (gen/return "   ")
    (gen/return "9007199254740992")
    (gen/return "99999999999999999999999999")
    (gen/return {:bad true})
    (gen/return [1 2])
    (gen/return true)
    (gen/choose 0 100000)
    #?(:clj (gen/return 99999999999999999999999999N))]))

(def ^:private gen-long-str
  (gen/fmap
   (fn [[n ch]] (apply str (repeat n ch)))
   (gen/tuple (gen/choose 0 1200) (gen/elements [\a \b \x \0 \f]))))

(def ^:private gen-candidate-entry
  (gen/one-of
   [(gen/return nil)
    (gen/return "")
    (gen/return "   ")
    (gen/return 12345)
    (gen/return "candidate:1 1 udp 2122260287 192.0.2.1 54400 typ host")
    gen-long-str
    (gen/return {"candidate" "ok" "sdpMid" "0"})
    (gen/return (into {} (map (fn [i] [(str "k" i) i]) (range 25))))]))

(defspec ^{:doc "Generative property proving normalize-browser-event never throws and bounds all numeric, string, and candidate fields."}
  prop-normalize-browser-event-never-throws-and-bounds-fields 80
  (prop/for-all [ev-type (gen/elements (vec browser-cli/valid-browser-event-types))
                 bad-seq gen-hostile-int
                 bad-ts gen-hostile-int
                 bad-gen gen-hostile-int
                 bad-bseq gen-hostile-int
                 bad-kepoch gen-hostile-int
                 bad-burn gen-hostile-int
                 peer-s gen-long-str
                 from-s gen-long-str
                 topic-s gen-long-str
                 sid-s gen-long-str
                 sub-s gen-long-str
                 oh-s gen-long-str
                 tr-s gen-long-str
                 pn-s gen-long-str
                 cands (gen/vector gen-candidate-entry 0 60)]
                (let [raw {"type" ev-type
                           "seq" bad-seq
                           "timestampMs" bad-ts
                           "generation" bad-gen
                           "broadcastSeq" bad-bseq
                           "keyEpoch" bad-kepoch
                           "burn" bad-burn
                           "peer" peer-s
                           "from" from-s
                           "topic" topic-s
                           "sessionId" sid-s
                           "subnetId" sub-s
                           "offerHash" oh-s
                           "transport" tr-s
                           "peerPetname" pn-s
                           "fromPetname" pn-s
                           "candidates" cands}
                      norm (browser-cli/normalize-browser-event {} raw)
                      js-ev (browser-cli/event->js-map norm)
                      bounded-int? (fn [v] (or (nil? v) (and (integer? v) (<= 0 v max-safe-int))))
                      bounded-str? (fn [v lim] (or (nil? v) (and (string? v) (<= (count v) lim))))
                      out-cands (:candidates norm)]
                  (and (map? js-ev)
                       (bounded-int? (:seq norm))
                       (integer? (:timestamp-ms norm))
                       (<= 0 (:timestamp-ms norm) max-safe-int)
                       (bounded-int? (:generation norm))
                       (bounded-int? (:broadcast-seq norm))
                       (bounded-int? (:key-epoch norm))
                       (bounded-int? (:burn norm))
                       (bounded-str? (:peer norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:from norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:topic norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:session-id norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:subnet-id norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:offer-hash norm) browser-cli/max-browser-event-id-len)
                       (bounded-str? (:transport norm) browser-cli/max-browser-event-transport-len)
                       (bounded-str? (:peer-petname norm) browser-cli/max-browser-event-petname-len)
                       (bounded-str? (:from-petname norm) browser-cli/max-browser-event-petname-len)
                       (<= (count out-cands) browser-cli/max-browser-event-candidates)
                       (every? (fn [c]
                                 (or (and (string? c)
                                          (pos? (count c))
                                          (<= (count c) browser-cli/max-browser-event-candidate-str-len))
                                     (and (map? c)
                                          (<= (count c) browser-cli/max-browser-event-candidate-map-keys))))
                               out-cands)))))

(deftest test-normalize-browser-event-valid-edge-values
  (testing "Preserves 0 and max safe int; drops overflow, negative, and malformed values"
    (let [ok-ev (browser-cli/normalize-browser-event
                 {}
                 {"type" "rendezvous-header-received"
                  "seq" 0
                  "timestampMs" "1797967000000"
                  "generation" "0"
                  "broadcastSeq" max-safe-int
                  "keyEpoch" 2
                  "burn" 0
                  "offerHash" "abc123"})
          bad-ev (browser-cli/normalize-browser-event
                  {}
                  {"type" "p2p-offer-received"
                   "seq" "2abc"
                   "timestampMs" -10
                   "generation" (inc max-safe-int)
                   "broadcastSeq" "99999999999999999999"
                   "keyEpoch" -1
                   "burn" "100x"
                   "candidates" ["valid-1" "" nil 42 (apply str (repeat 600 "x"))]})]
      (is (= 0 (:seq ok-ev)))
      (is (= 1797967000000 (:timestamp-ms ok-ev)))
      (is (= 0 (:generation ok-ev)))
      (is (= max-safe-int (:broadcast-seq ok-ev)))
      (is (= 2 (:key-epoch ok-ev)))
      (is (= 0 (:burn ok-ev)))
      (is (= "abc123" (:offer-hash ok-ev)))
      (is (nil? (:seq bad-ev)))
      (is (= 0 (:timestamp-ms bad-ev)))
      (is (nil? (:generation bad-ev)))
      (is (nil? (:broadcast-seq bad-ev)))
      (is (nil? (:key-epoch bad-ev)))
      (is (nil? (:burn bad-ev)))
      (is (= ["valid-1"] (:candidates bad-ev))))))

(deftest test-known-external-wire-effects-documented
  (testing "Every allowlisted wire effect kind names its owning executor(s)"
    (is (seq ln-shared/known-external-wire-effects))
    (doseq [[k meta-map] ln-shared/known-external-wire-effects]
      (is (keyword? k))
      (is (seq (:executors meta-map))
          (str "Allowlisted wire effect " k " must document owning executors")))))

#?(:clj
   (defn- strip-comment-lines
     [src]
     (->> (str/split-lines src)
          (remove #(re-matches #"\s*;.*" %))
          (str/join "\n"))))

#?(:clj
   (defn- skip-string
     [src i]
     (let [n (count src)]
       (loop [j (inc i)]
         (cond
           (>= j n) n
           (= \\ (.charAt src j)) (recur (min n (+ j 2)))
           (= \" (.charAt src j)) (inc j)
           :else (recur (inc j)))))))

#?(:clj
   (defn- skip-comment
     [src i]
     (let [n (count src)]
       (loop [j i]
         (cond
           (>= j n) n
           (= \newline (.charAt src j)) (inc j)
           :else (recur (inc j)))))))

#?(:clj
   (defn- skip-ws-and-comments
     [src i]
     (let [n (count src)]
       (loop [j i]
         (cond
           (>= j n) n
           (let [c (.charAt src j)] (or (Character/isWhitespace c) (= \, c)))
           (recur (inc j))
           (= \; (.charAt src j))
           (recur (skip-comment src j))
           :else j)))))

#?(:clj
   (defn- scan-token-end
     "Returns index immediately after a symbol/keyword/number token starting at `start`."
     [src start]
     (let [n (count src)]
       (loop [j start]
         (if (or (>= j n)
                 (let [ch (.charAt src j)]
                   (or (Character/isWhitespace ch)
                       (#{\( \) \[ \] \{ \} \; \" \,} ch))))
           j
           (recur (inc j)))))))

#?(:clj
   (defn- find-handle-serve-line-calls
     "Single-pass O(N) stack scanner (Wave 15C, closes Vector 1642 L1):
      Finds ALL real `(ln-shared/handle-serve-line! ...)` call forms (skipping comments,
      strings, regexes, char literals, and `#_` discards) and extracts each call's
      top-level `io` map keys (4th element of the list form)."
     [src]
     (let [n (count src)
           record-atom-start (fn [stack tok discarded?]
                               (if (or discarded? (empty? stack))
                                 stack
                                 (let [top (peek stack)
                                       next-idx (inc (:child-idx top))
                                       top1 (cond-> (assoc top :child-idx next-idx)
                                              (and (= :list (:kind top)) (= 1 next-idx) (some? tok))
                                              (assoc :head tok :is-call? (= tok "ln-shared/handle-serve-line!"))
                                              (and (:is-target-io? top) (odd? next-idx) (some? tok))
                                              (update :io-keys conj tok))]
                                   (conj (pop stack) top1))))]
       (loop [i 0
              stack []
              dstack []
              calls []]
         (let [k (skip-ws-and-comments src i)]
           (if (>= k n)
             calls
             (let [c (.charAt src k)
                   discarding? (and (seq dstack) (<= (peek dstack) (count stack)))]
               (cond
                 ;; Reader discard `#_`
                 (and (= \# c) (< (inc k) n) (= \_ (.charAt src (inc k))))
                 (recur (+ k 2) stack (conj dstack (count stack)) calls)

                 ;; Regex literal `#"..."`
                 (and (= \# c) (< (inc k) n) (= \" (.charAt src (inc k))))
                 (let [e (skip-string src (inc k))
                       s1 (record-atom-start stack nil discarding?)
                       ds1 (if (and discarding? (= (peek dstack) (count stack)))
                             (pop dstack)
                             dstack)]
                   (recur e s1 ds1 calls))

                 ;; Anon fn `#(` or set literal `#{` — delegate to delimiter open below
                 (and (= \# c) (< (inc k) n) (#{\( \{} (.charAt src (inc k))))
                 (recur (inc k) stack dstack calls)

                 ;; String literal `"..."`
                 (= \" c)
                 (let [e (skip-string src k)
                       s1 (record-atom-start stack nil discarding?)
                       ds1 (if (and discarding? (= (peek dstack) (count stack)))
                             (pop dstack)
                             dstack)]
                   (recur e s1 ds1 calls))

                 ;; Char literal `\x`, `\newline`, `\space`, `\uXXXX`
                 (= \\ c)
                 (let [e (if (and (< (inc k) n) (Character/isLetter (.charAt src (inc k))))
                           (scan-token-end src (inc k))
                           (min n (+ k 2)))
                       s1 (record-atom-start stack nil discarding?)
                       ds1 (if (and discarding? (= (peek dstack) (count stack)))
                             (pop dstack)
                             dstack)]
                   (recur e s1 ds1 calls))

                 ;; Opening delimiters `(`, `[`, `{`
                 (contains? #{\( \[ \{} c)
                 (let [s-bumped (record-atom-start stack nil discarding?)
                       parent (peek s-bumped)
                       kind (case c \( :list \[ :vec \{ :map)
                       io-merge-arg? (and (not discarding?)
                                          (= :list kind)
                                          (some? parent)
                                          (:is-call? parent)
                                          (= 4 (:child-idx parent)))
                       target-io? (and (not discarding?)
                                       (= :map kind)
                                       (some? parent)
                                       (or (and (:is-call? parent) (= 4 (:child-idx parent)))
                                           (and (:is-io-merge-arg? parent) (= "merge" (:head parent)))))
                       frame {:kind kind
                              :open-idx k
                              :child-idx 0
                              :head nil
                              :is-call? false
                              :is-io-merge-arg? io-merge-arg?
                              :is-target-io? target-io?
                              :io-keys (when target-io? #{})
                              :captured-io nil
                              :discarded? discarding?}]
                   (recur (inc k) (conj s-bumped frame) dstack calls))

                 ;; Closing delimiters `)`, `]`, `}`
                 (contains? #{\) \] \}} c)
                 (if (empty? stack)
                   (recur (inc k) stack dstack calls)
                   (let [frame (peek stack)
                         rest-stack (pop stack)
                         calls1 (if (and (:is-call? frame) (not (:discarded? frame)))
                                  (conj calls {:offset (:open-idx frame) :io-keys (:captured-io frame)})
                                  calls)
                         propagated-io (cond
                                         (:is-target-io? frame) (:io-keys frame)
                                         (and (:is-io-merge-arg? frame) (= "merge" (:head frame))) (:captured-io frame)
                                         :else nil)
                         rest-stack1 (if (and (set? propagated-io) (seq rest-stack))
                                       (conj (pop rest-stack)
                                             (update (peek rest-stack) :captured-io #(into (or % #{}) propagated-io)))
                                       rest-stack)
                         ds1 (if (and (seq dstack) (= (peek dstack) (count rest-stack)))
                               (pop dstack)
                               dstack)]
                     (recur (inc k) rest-stack1 ds1 calls1)))

                 ;; Reader macro prefixes (`'`, `` ` ``, `~`, `@`, `^`, `#`) — advance 1 char
                 (#{\' \` \~ \@ \^ \#} c)
                 (recur (inc k) stack dstack calls)

                 ;; Atom token (symbol/keyword/number)
                 :else
                 (let [e (scan-token-end src k)
                       e' (if (= e k) (inc k) e)
                       tok (subs src k e')
                       s1 (record-atom-start stack tok discarding?)
                       ds1 (if (and discarding? (= (peek dstack) (count stack)))
                             (pop dstack)
                             dstack)]
                   (recur e' s1 ds1 calls))))))))))

#?(:clj
   (deftest test-known-external-source-markers-present
     (testing "Every cited executor marker exists in non-comment source lines"
       (doseq [[k {:keys [source-markers]}] ln-shared/known-external-wire-effects
               {:keys [path contains]} source-markers]
         (let [code (strip-comment-lines (slurp (io/file path)))]
           (is (str/includes? code contains)
               (str "Missing executor marker " contains " in " path " for " k)))))))

#?(:clj
   (deftest test-all-handle-serve-line-io-maps-wire-keybox-fetch
     (testing "Form parser ignores comments/strings/discards and rejects missing :fetch-keybox-bundle!"
       (let [fake-src ";; (ln-shared/handle-serve-line! a b {:fetch-keybox-bundle! x})\n#_(ln-shared/handle-serve-line! a b {:fetch-keybox-bundle! x})\n#_ #_ :skip (ln-shared/handle-serve-line! a b {:fetch-keybox-bundle! x})\n(def s \"(ln-shared/handle-serve-line! a b {:fetch-keybox-bundle! x})\")\n(ln-shared/handle-serve-line! a \\newline {:emit! e :nested {:fetch-keybox-bundle! nope}})"
             parsed (find-handle-serve-line-calls fake-src)]
         (is (= 1 (count parsed)))
         (is (= #{":emit!" ":nested"} (:io-keys (first parsed))))))
     (testing "Every real ln-shared/handle-serve-line! call site wires top-level :fetch-keybox-bundle!"
       (doseq [path ["src/bitecho/node_main.cljs" "src/bitecho/shell/light_node.clj"]]
         (let [src (slurp (io/file path))
               calls (find-handle-serve-line-calls src)]
           (is (seq calls) (str "Expected at least one ln-shared/handle-serve-line! call in " path))
           (doseq [{:keys [offset io-keys]} calls]
             (is (set? io-keys)
                 (str path " call at offset " offset " must pass an io map literal or (merge ... {...})"))
             (is (contains? io-keys ":fetch-keybox-bundle!")
                 (str path " call at offset " offset " io map is missing top-level :fetch-keybox-bundle!"))))))))
