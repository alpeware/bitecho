(ns bitecho.storage-rpc-multichunk-put-test
  "Strict-TDD generative & integration tests for FIX-STORAGE-RPC-MULTICHUNK-PUT
   (Option 1): transparent > 192 KiB multi-chunk uploads over signed `:blob-put-chunk`
   + BIP-017a chunk manifest + `:pointer-put` Storage RPC, fail-closed partial chunk
   failure handling, and transparent reassembly on read (Rules 1, 2, 5)."
  (:require [bitecho.core.data :as data]
            [bitecho.crypto :as crypto]
            [bitecho.fressian :as fressian]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.storage :as hub-storage]
            [bitecho.light-node.cli :as cli]
            [bitecho.shell.light-node-shared :as shared]
            #?(:clj [bitecho.shell.tracker-fold :as tracker-fold])
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.transport.rpc :as rpc]
            #?(:clj [clojure.string :as str])
            [clojure.test :refer [deftest is testing]]
            [clojure.test.check :as tc]
            [clojure.test.check.generators :as gen]
            [clojure.test.check.properties :as prop]))

(defn- make-bytes
  [n seed-byte]
  #?(:clj (let [bs (byte-array n)]
            (dotimes [i n]
              (aset bs i (unchecked-byte (mod (+ i seed-byte) 251))))
            bs)
     :cljs (let [bs (js/Uint8Array. n)]
             (dotimes [i n]
               (aset bs i (mod (+ i seed-byte) 251)))
             bs)))

(defn- byte-len
  [bs]
  #?(:clj (alength ^bytes bs)
     :cljs (.-length bs)))

(defn- bytes-equal?
  [a b]
  (and (= (byte-len a) (byte-len b))
       (= (crypto/sha256-hex a) (crypto/sha256-hex b))))

(defn- make-test-identity
  []
  (let [kp (crypto/generate-keypair "multichunk-rpc-test-id")]
    {:pubkey-hex (fressian/bytes->hex (:public kp))
     :privkey-bytes (:private kp)}))

(def ^:private gen-hex64
  (gen/fmap #(apply str %)
            (gen/vector (gen/elements (vec "0123456789abcdef")) 64)))

;; =============================================================================
;; 1. Pure Generative Tests (Rule 1 & Rule 2)
;; =============================================================================

(deftest plan-rpc-chunk-slices-generative-test
  (testing "any valid total-bytes and requested chunk size yields contiguous <= 192 KiB slices summing to total-bytes"
    (let [res (tc/quick-check
               100
               (prop/for-all [total-bytes (gen/choose 1 (* 10 1024 1024))
                              req-chunk (gen/elements [nil
                                                       chunk-const/min-chunk-bytes
                                                       131072
                                                       163840
                                                       chunk-const/max-rpc-storage-chunk-bytes
                                                       262144
                                                       chunk-const/default-chunk-bytes
                                                       chunk-const/max-chunk-bytes])]
                             (let [plan (chunk-const/plan-rpc-chunk-slices total-bytes req-chunk)]
                               (and (:ok? plan)
                                    (let [slices (:slices plan)
                                          eff-cs (:chunk-size plan)
                                          sum-sz (reduce + 0 (map :size slices))
                                          clamped? (boolean (and req-chunk (> req-chunk chunk-const/max-rpc-storage-chunk-bytes)))]
                                      (and (<= eff-cs chunk-const/max-rpc-storage-chunk-bytes)
                                           (>= eff-cs chunk-const/min-chunk-bytes)
                                           (= total-bytes sum-sz)
                                           (every? true?
                                                   (map-indexed
                                                    (fn [idx {:keys [index offset size]}]
                                                      (and (= idx index)
                                                           (= (* idx eff-cs) offset)
                                                           (pos? size)
                                                           (<= size eff-cs)
                                                           (<= size chunk-const/max-rpc-storage-chunk-bytes)))
                                                    slices))
                                           (if clamped?
                                             (and (= eff-cs chunk-const/max-rpc-storage-chunk-bytes)
                                                  (some #(= :cap-ceiling-clamped (:kind %)) (:effects plan)))
                                             (empty? (:effects plan)))))))))]
      (is (:pass? res) (pr-str res)))))

(deftest try-parse-chunk-manifest-bytes-generative-test
  (testing "canonical BIP-017a manifests round-trip through try-parse-chunk-manifest-bytes; non-manifests return nil"
    (let [owner-pk (:pubkey-hex (make-test-identity))
          res (tc/quick-check
               50
               (prop/for-all [chunk-count (gen/choose 1 8)
                              last-size (gen/choose 1 chunk-const/max-rpc-storage-chunk-bytes)
                              cids (gen/vector gen-hex64 8)
                              total-sha gen-hex64]
                             (let [cs chunk-const/max-rpc-storage-chunk-bytes
                                   chunks (vec (for [i (range chunk-count)]
                                                 {"index" i
                                                  "cid" (nth cids i)
                                                  "size" (if (= i (dec chunk-count)) last-size cs)}))
                                   total-bytes (reduce + 0 (map #(get % "size") chunks))
                                   built (chunk-const/build-chunk-manifest
                                          {:artifact-name "axiom.edn"
                                           :content-type "application/edn"
                                           :chunk-size cs
                                           :total-bytes total-bytes
                                           :total-sha256 total-sha
                                           :state-owner owner-pk
                                           :grace-epochs chunk-const/min-grace-epochs
                                           :chunks chunks})
                                   parsed (chunk-const/try-parse-chunk-manifest-bytes
                                           (fressian/utf8->bytes (:jcs-json built)))]
                               (and (:ok? built)
                                    (:ok? parsed)
                                    (= (:manifest-cid built) (:manifest-cid parsed))
                                    (= total-sha (get-in parsed [:manifest "total_sha256"]))))))]
      (is (:pass? res) (pr-str res)))
    (is (nil? (chunk-const/try-parse-chunk-manifest-bytes (fressian/utf8->bytes "{:actor :axiom :entries []}"))))
    (is (nil? (chunk-const/try-parse-chunk-manifest-bytes (fressian/utf8->bytes "{\"hello\":\"world\"}"))))
    (is (nil? (chunk-const/try-parse-chunk-manifest-bytes (fressian/utf8->bytes "plain text"))))
    (is (nil? (chunk-const/try-parse-chunk-manifest-bytes (make-bytes 16 9))))))

;; =============================================================================
;; 2. Storage-RPC Single-Chunk Regression + Multi-Chunk Upload & Reassembly
;; =============================================================================

(defn- make-mock-rpc-store
  []
  (let [blobs (atom {})
        pointers (atom {})
        ops (atom [])
        req-ids (atom [])
        chunk-sizes (atom [])]
    {:blobs blobs
     :pointers pointers
     :ops ops
     :req-ids req-ids
     :chunk-sizes chunk-sizes
     :send-http-rpc!
     (fn [_ep _wb req cb]
       (swap! ops conj (:op req))
       (swap! req-ids conj (:req-id req))
       (case (:op req)
         :blob-put-chunk
         (let [params (:payload req)
               bs (:bytes params)
               cid (:cid params)
               sz (byte-len bs)]
           (swap! chunk-sizes conj sz)
           (if (> sz rpc/max-blob-chunk-bytes)
             (cb {:ok? false :status 413 :error :chunk-length-exceeds-mtu :rpc-error :chunk-length-exceeds-mtu})
             (do
               (swap! blobs assoc cid bs)
               (cb {:ok? true
                    :rpc-res (rpc/make-rpc-res (:req-id req) true {:stored true :cid cid} nil)}))))

         :blob-get-chunk
         (let [{:keys [cid offset length]} (:payload req)
               bs (get @blobs cid)]
           (if-not bs
             (cb {:ok? false :status 404 :error :not-found})
             (let [total (byte-len bs)
                   off (long (or offset 0))
                   end (min total (+ off (long (or length rpc/max-blob-chunk-bytes))))
                   slice #?(:clj (java.util.Arrays/copyOfRange ^bytes bs (int off) (int end))
                            :cljs (.slice bs off end))]
               (cb {:ok? true
                    :rpc-res (rpc/make-rpc-res (:req-id req) true
                                               {:cid cid :bytes slice :total-bytes total}
                                               nil)}))))

         :pointer-put
         (let [ptr (get-in req [:payload :pointer])
               k [(:pointer/subnet ptr) (:pointer/path ptr)]]
           (swap! pointers assoc k ptr)
           (cb {:ok? true
                :rpc-res (rpc/make-rpc-res (:req-id req) true {:stored true} nil)}))

         (cb {:ok? false :error :unsupported-op})))}))

(deftest storage-rpc-single-chunk-boundary-no-regression-test
  (testing "blobs <= 192 KiB (exact boundary 196,608 B) keep single-chunk :blob-put-chunk + :pointer-put"
    (let [id (make-test-identity)
          raw (make-bytes rpc/max-blob-chunk-bytes 17)
          cid (crypto/sha256-hex raw)
          ptr (data/sign-pointer (:privkey-bytes id)
                                 {:pointer/subnet "bitecho.org/dev"
                                  :pointer/path "plans/small.edn"
                                  :pointer/authority (:pubkey-hex id)
                                  :pointer/seq 1
                                  :pointer/leader-term 1
                                  :pointer/target cid
                                  :pointer/proof {:proof/type :self}})
          store (make-mock-rpc-store)
          state-atom (atom {:diagnostics {}})
          out (atom nil)]
      (shared/storage-rpc-put-artifact!
       state-atom
       {:blob {:blob/cid cid :blob/bytes raw :blob/media-type "application/edn"}
        :pointer ptr
        :subnet "bitecho.org/dev"}
       (assoc id :relay-url "https://ns1.bitecho.org" :relay-only? true :wire-available? false)
       {:send-http-rpc! (:send-http-rpc! store)}
       #(reset! out %))
      (is (true? (:ok? @out)))
      (is (not (:chunked? @out)))
      (is (= [:blob-put-chunk :pointer-put] @(:ops store)))
      (is (= [rpc/max-blob-chunk-bytes] @(:chunk-sizes store)))
      (is (= cid (get-in @(:pointers store) [["bitecho.org/dev" "plans/small.edn"] :pointer/target]))))))

(deftest storage-rpc-multichunk-put-and-reassembly-test
  (doseq [size-bytes [(* 220 1024) (* 450 1024)]]
    (testing (str "blob of " size-bytes " B (> 192 KiB) uploads via <= 192 KiB :blob-put-chunk + manifest + :pointer-put and reassembles byte-for-byte")
      (let [id (make-test-identity)
            raw (make-bytes size-bytes 31)
            orig-cid (crypto/sha256-hex raw)
            ptr (data/sign-pointer (:privkey-bytes id)
                                   {:pointer/subnet "bitecho.org/dev"
                                    :pointer/path "plans/tracker/actors/axiom.edn"
                                    :pointer/authority (:pubkey-hex id)
                                    :pointer/seq 42
                                    :pointer/leader-term 1
                                    :pointer/target orig-cid
                                    :pointer/proof {:proof/type :self}})
            store (make-mock-rpc-store)
            state-atom (atom {:diagnostics {}})
            put-out (atom nil)]
        (shared/storage-rpc-put-artifact!
         state-atom
         {:blob {:blob/cid orig-cid :blob/bytes raw :blob/media-type "application/edn"}
          :pointer ptr
          :subnet "bitecho.org/dev"}
         (assoc id :relay-url "https://ns1.bitecho.org" :relay-only? true :wire-available? false)
         {:send-http-rpc! (:send-http-rpc! store)}
         #(reset! put-out %))
        (is (true? (:ok? @put-out)) (pr-str @put-out))
        (is (true? (:chunked? @put-out)))
        (is (= orig-cid (:total-sha256 @put-out)))
        (is (= size-bytes (:total-bytes @put-out)))
        ;; Every chunk + manifest uploaded via :blob-put-chunk is <= 192 KiB
        (is (every? #(<= % rpc/max-blob-chunk-bytes) @(:chunk-sizes store)))
        ;; Exact op sequence: N chunks + 1 manifest + 1 pointer-put
        (let [expected-chunks (quot (+ size-bytes (dec rpc/max-blob-chunk-bytes)) rpc/max-blob-chunk-bytes)]
          (is (= expected-chunks (:chunks-count @put-out)))
          (is (= (conj (vec (repeat (inc expected-chunks) :blob-put-chunk)) :pointer-put)
                 @(:ops store))))
        ;; Unique req-ids across all RPCs (prevents voucher replay)
        (is (= (count @(:req-ids store)) (count (set @(:req-ids store)))))
        ;; Published pointer points to manifest blob CID and verifies cleanly
        (let [stored-ptr (get @(:pointers store) ["bitecho.org/dev" "plans/tracker/actors/axiom.edn"])
              manifest-blob-cid (:cid @put-out)]
          (is (= manifest-blob-cid (:pointer/target stored-ptr)))
          (is (true? (:ok? (data/verify-pointer stored-ptr))))
          ;; Fetch manifest + reassemble over Storage RPC and verify byte-for-byte identity
          (let [m-out (atom nil)
                r-out (atom nil)]
            (shared/storage-rpc-get-blob!
             state-atom
             {:cid manifest-blob-cid :subnet "bitecho.org/dev"}
             (assoc id :relay-url "https://ns1.bitecho.org" :relay-only? true :wire-available? false)
             {:send-http-rpc! (:send-http-rpc! store)}
             #(reset! m-out %))
            (is (true? (:ok? @m-out)))
            (let [mval (chunk-const/try-parse-chunk-manifest-bytes (:bytes @m-out))]
              (is (true? (:ok? mval)))
              (is (= orig-cid (get-in mval [:manifest "total_sha256"])))
              (shared/storage-rpc-reassemble-chunk-manifest!
               state-atom
               mval
               {:subnet "bitecho.org/dev"}
               (assoc id :relay-url "https://ns1.bitecho.org" :relay-only? true :wire-available? false)
               {:send-http-rpc! (:send-http-rpc! store)}
               #(reset! r-out %))
              (is (true? (:ok? @r-out)) (pr-str @r-out))
              (is (= orig-cid (:cid @r-out)))
              (is (bytes-equal? raw (:bytes @r-out))))))))))

;; =============================================================================
;; 3. Partial Chunk Failure Fail-Closed (No Dangling Pointer, Counted Diagnose)
;; =============================================================================

(deftest storage-rpc-multichunk-partial-failure-fail-closed-test
  (testing "failure on chunk 1 fails closed with counted :diagnose and NEVER uploads manifest or pointer"
    (let [id (make-test-identity)
          raw (make-bytes (* 450 1024) 7)
          orig-cid (crypto/sha256-hex raw)
          ptr (data/sign-pointer (:privkey-bytes id)
                                 {:pointer/subnet "bitecho.org/dev"
                                  :pointer/path "plans/tracker.edn"
                                  :pointer/authority (:pubkey-hex id)
                                  :pointer/seq 5
                                  :pointer/leader-term 1
                                  :pointer/target orig-cid
                                  :pointer/proof {:proof/type :self}})
          ops (atom [])
          diags (atom [])
          chunk-call (atom 0)
          state-atom (atom {:diagnostics {}})
          out (atom nil)]
      (shared/storage-rpc-put-artifact!
       state-atom
       {:blob {:blob/cid orig-cid :blob/bytes raw :blob/media-type "application/edn"}
        :pointer ptr
        :subnet "bitecho.org/dev"}
       (assoc id :relay-url "https://ns1.bitecho.org" :relay-only? true :wire-available? false)
       {:emit-diagnose! #(swap! diags conj %)
        :send-http-rpc! (fn [_ep _wb req cb]
                          (swap! ops conj (:op req))
                          (let [n (swap! chunk-call inc)]
                            (if (= n 2)
                              (cb {:ok? false :status 402 :error :payment-required :rpc-error :storage-rpc-enforcement-required})
                              (cb {:ok? true
                                   :rpc-res (rpc/make-rpc-res (:req-id req) true {:stored true} nil)}))))}
       #(reset! out %))
      (is (false? (:ok? @out)))
      (is (= :blob-put-chunk (:stage @out)))
      (is (= 1 (:chunk-index @out)))
      ;; Only chunk 0 and chunk 1 were attempted; NEVER manifest or pointer-put
      (is (= [:blob-put-chunk :blob-put-chunk] @ops))
      (is (not (some #{:pointer-put} @ops)))
      (is (= 1 (get-in @state-atom [:diagnostics :chunk-upload-failed])))
      (is (some #(= :chunk-upload-failed (:reason %)) @diags)))))

;; =============================================================================
;; 4. Transparent commit-artifact-put-outcome + exec-artifact-get Reassembly
;; =============================================================================

(deftest commit-and-exec-artifact-get-transparent-chunk-manifest-test
  (testing "commit-artifact-put-outcome + artifact-get transparently serves reassembled bytes and verifies --out SHA-256"
    (let [id (make-test-identity)
          raw (make-bytes (* 220 1024) 13)
          orig-cid (crypto/sha256-hex raw)
          st0 {:pubkey (:pubkey-hex id)
               :subnet-id "bitecho.org/dev"
               :economy-enabled? false
               :diagnostics {}}
          prep (hub-dispatch/prepare-artifact-put
                st0
                {"cmd" "artifact-put"
                 "subnet_id" "bitecho.org/dev"
                 "path" "plans/tracker/actors/axiom.edn"
                 "bytes" raw}
                (:privkey-bytes id)
                "bitecho.org/dev")
          store (make-mock-rpc-store)
          rpc-out (atom nil)]
      (is (true? (:ok? prep)))
      (shared/storage-rpc-put-artifact!
       nil
       {:blob (get-in prep [:publish-intent :blob])
        :pointer (get-in prep [:publish-intent :pointer])
        :subnet "bitecho.org/dev"}
       (assoc id :relay-url "https://ns1.bitecho.org" :relay-only? true :wire-available? false)
       {:send-http-rpc! (:send-http-rpc! store)}
       #(reset! rpc-out %))
      (is (true? (:ok? @rpc-out)))
      (let [committed (hub-storage/commit-artifact-put-outcome
                       st0
                       (:publish-intent prep)
                       (merge {:ok? true :endpoints ["https://ns1.bitecho.org"] :transport (:transport @rpc-out)}
                              (select-keys @rpc-out [:chunked? :cid :manifest-cid :total-sha256 :chunks-count :pointer :manifest-blob])))
            st1 (:state committed)
            get-res (hub-dispatch/handle-command
                     st1
                     {"cmd" "artifact-get"
                      "subnet_id" "bitecho.org/dev"
                      "path" "plans/tracker/actors/axiom.edn"}
                     (:privkey-bytes id)
                     {})
            resp (:response get-res)]
        (is (true? (:ok? committed)))
        (is (true? (get resp "ok")) (pr-str resp))
        (is (true? (get resp "chunked")))
        (is (= orig-cid (get resp "cid")))
        (is (= (:cid @rpc-out) (get resp "manifest_blob_cid")))
        (is (= (byte-len raw) (get resp "size_bytes")))
        (let [written (atom nil)
              wres (cli/maybe-write-artifact-out-file!
                    "artifact-get"
                    {"cmd" "artifact-get" "out_file" "/tmp/axiom.edn"}
                    resp
                    (atom st1)
                    {:write-bytes-atomic! (fn [_p bs] (reset! written bs))})]
          (is (true? (:ok? wres)) (pr-str wres))
          (is (bytes-equal? raw @written)))))))

#?(:clj
   (deftest tracker-fold-transparent-chunk-manifest-reassembly-test
     (testing "tracker-fold/fetch-actor-log! transparently reassembles > 192 KiB BIP-017a chunked actor logs"
       (let [id (make-test-identity)
             ;; Build a > 192 KiB EDN actor log
             big-note (apply str (repeat (* 220 1024) "x"))
             actor-log {:actor :axiom :entries [{:id "E-1" :note big-note}]}
             log-bytes (.getBytes (pr-str actor-log) "UTF-8")
             log-cid (crypto/sha256-hex log-bytes)
             store (make-mock-rpc-store)
             put-out (atom nil)]
         (shared/storage-rpc-put-artifact!
          nil
          {:blob {:blob/cid log-cid :blob/bytes log-bytes :blob/media-type "application/edn"}
           :subnet "bitecho.org/dev"}
          (assoc id :relay-url "https://ns1.bitecho.org" :relay-only? true :wire-available? false)
          {:send-http-rpc! (:send-http-rpc! store)}
          #(reset! put-out %))
         (is (true? (:ok? @put-out)))
         (is (true? (:chunked? @put-out)))
         (let [manifest-blob-cid (:cid @put-out)
               mock-get! (fn [^String url]
                           (if (str/includes? url "/artifact/v1/pointer")
                             (.getBytes (pr-str {:cid manifest-blob-cid :seq 7}) "UTF-8")
                             (let [cid-part (-> url
                                                (str/split #"/artifact/v1/blob/")
                                                second
                                                (str/split #"\?")
                                                first)]
                               (or (get @(:blobs store) cid-part)
                                   (throw (java.io.FileNotFoundException. url))))))
               fetched (tracker-fold/fetch-actor-log!
                        "https://ns1.bitecho.org"
                        "bitecho.org/dev"
                        :axiom
                        "plans/tracker/actors/axiom.edn"
                        {:get-bytes-fn mock-get!})]
           (is (= :axiom (:actor fetched)))
           (is (= 7 (:seq fetched)))
           (is (= actor-log (:log fetched))))))))
