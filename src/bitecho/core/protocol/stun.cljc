(ns bitecho.core.protocol.stun
  "Pure Sans-IO RFC 5389 STUN Binding responder/client codec, light-node P2P candidate
   builder, and canonical home-node vs light-node P2P/ingress capability taxonomy.

   Zero I/O, zero side effects (Rule 2). Shared across JVM and Node.js/CLJS shells."
  (:require [clojure.string :as str]))

(def default-stun-port
  "Canonical RFC 5389 STUN UDP port exposed by Bitecho bootstrap/full nodes."
  3478)

(def stun-magic-cookie
  "RFC 5389 STUN magic cookie (0x2112A442)."
  0x2112A442)

(def ^:private magic-cookie-bytes [0x21 0x12 0xA4 0x42])

(def msg-type-binding-request
  "RFC 5389 STUN Binding Request message type (0x0001)."
  0x0001)

(def msg-type-binding-response
  "RFC 5389 STUN Binding Success Response message type (0x0101)."
  0x0101)

(def attr-mapped-address
  "RFC 5389 MAPPED-ADDRESS attribute type (0x0001)."
  0x0001)

(def attr-xor-mapped-address
  "RFC 5389 XOR-MAPPED-ADDRESS attribute type (0x0020)."
  0x0020)

(def node-role-capabilities
  "Canonical capability split between Bitecho home/full nodes and light nodes (P2P scope #4).
   - `:home-node`: hosts an ingress relay, manages UPnP port mappings, terminates ACME TLS,
     and answers RFC 5389 STUN Binding Requests, in addition to client capabilities.
   - `:light-node`: connects via an ingress relay, establishes direct UDP/mDNS P2P legs,
     and gathers STUN `srflx` candidates; does NOT host an ingress relay or manage UPnP."
  {:home-node #{:host-ingress-relay
                :upnp-port-mapping
                :acme-tls
                :stun-responder
                :connect-ingress-relay
                :direct-udp-p2p
                :stun-srflx-gather
                :mdns-lan-p2p}
   :light-node #{:connect-ingress-relay
                 :direct-udp-p2p
                 :stun-srflx-gather
                 :mdns-lan-p2p}})

(defn role-supports?
  "Returns true iff `role` (`:home-node` or `:light-node`) supports `capability`."
  [role capability]
  (contains? (get node-role-capabilities role #{}) capability))

(defn bytes->vec
  "Converts a JVM byte[] or CLJS Uint8Array/Buffer into a vector of unsigned ints (0..255)."
  [bs]
  (cond
    (nil? bs) []
    (vector? bs) (mapv #(bit-and (int %) 0xff) bs)
    :else
    #?(:clj (let [^bytes arr bs
                  n (alength arr)]
              (mapv #(bit-and (int (aget arr %)) 0xff) (range n)))
       :cljs (let [n (.-length bs)]
               (mapv #(bit-and (aget bs %) 0xff) (range n))))))

(defn vec->bytes
  "Converts a sequence of unsigned ints (0..255) into a platform byte array (byte[] / Uint8Array)."
  [xs]
  #?(:clj (byte-array (map #(unchecked-byte (bit-and (int %) 0xff)) xs))
     :cljs (js/Uint8Array. (clj->js (mapv #(bit-and (int %) 0xff) xs)))))

(defn- u16-be [v idx]
  (bit-or (bit-shift-left (nth v idx) 8)
          (nth v (inc idx))))

(defn- u32-be [v idx]
  (+ (* (nth v idx) 16777216)
     (* (nth v (+ idx 1)) 65536)
     (* (nth v (+ idx 2)) 256)
     (nth v (+ idx 3))))

(defn- put-u16-be [n]
  [(bit-and (unsigned-bit-shift-right n 8) 0xff)
   (bit-and n 0xff)])

(defn- parse-ipv4-bytes
  "Parses a dotted-quad IPv4 string into a 4-byte vector, or nil if invalid."
  [ip-str]
  (when (string? ip-str)
    (let [s (str/trim ip-str)
          s (if (str/starts-with? s "::ffff:") (subs s 7) s)
          parts (str/split s #"\.")]
      (when (= 4 (count parts))
        (let [nums (keep (fn [p]
                           (when (re-matches #"\d{1,3}" p)
                             (let [n (#?(:clj Integer/parseInt :cljs js/parseInt) p 10)]
                               (when (<= 0 n 255) n))))
                         parts)]
          (when (= 4 (count nums))
            (vec nums)))))))

(defn- parse-ipv6-bytes
  "Parses a standard IPv6 literal (including `::` zero compression) into a 16-byte vector, or nil."
  [ip-str]
  (when (and (string? ip-str) (str/includes? ip-str ":"))
    (let [s (-> (str/trim ip-str)
                (str/replace #"^\[|\]$" "")
                (str/replace #"%.*$" ""))
          halves (str/split s #"::" -1)]
      (when (<= (count halves) 2)
        (let [parse-group (fn [g]
                            (when (re-matches #"[0-9a-fA-F]{1,4}" g)
                              (#?(:clj Integer/parseInt :cljs js/parseInt) g 16)))
              left-parts (if (str/blank? (first halves)) [] (str/split (first halves) #":"))
              right-parts (if (or (= 1 (count halves)) (str/blank? (second halves)))
                            []
                            (str/split (second halves) #":"))
              left-nums (keep parse-group left-parts)
              right-nums (keep parse-group right-parts)]
          (when (and (= (count left-nums) (count left-parts))
                     (= (count right-nums) (count right-parts)))
            (let [total (+ (count left-nums) (count right-nums))]
              (cond
                (and (= 1 (count halves)) (= 8 total))
                (vec (mapcat put-u16-be left-nums))

                (and (= 2 (count halves)) (< total 8))
                (let [zeros (repeat (- 8 total) 0)]
                  (vec (mapcat put-u16-be (concat left-nums zeros right-nums))))

                :else nil))))))))

(defn- format-ipv4-bytes [bs]
  (str/join "." bs))

(defn- format-ipv6-bytes [bs]
  (let [groups (for [i (range 0 16 2)]
                 (let [v (u16-be bs i)]
                   #?(:clj (Integer/toHexString v)
                      :cljs (.toString v 16))))]
    (str/join ":" groups)))

(defn stun-binding-request?
  "Returns true iff `raw-bytes` is a structurally valid RFC 5389 STUN Binding Request."
  [raw-bytes]
  (let [v (bytes->vec raw-bytes)
        n (count v)]
    (and (>= n 20)
         (= msg-type-binding-request (u16-be v 0))
         (= stun-magic-cookie (u32-be v 4))
         (let [msg-len (u16-be v 2)]
           (and (zero? (mod msg-len 4))
                (<= (+ 20 msg-len) n))))))

(defn encode-binding-request
  "Purely encodes a minimal 20-byte unauthenticated RFC 5389 STUN Binding Request
   using the provided 12-byte `tx-id`."
  [tx-id]
  (let [tx (bytes->vec tx-id)]
    (when-not (= 12 (count tx))
      (throw (ex-info "STUN transaction ID must be exactly 12 bytes"
                      {:tx-id-length (count tx)})))
    (vec->bytes
     (concat [0x00 0x01 0x00 0x00]
             magic-cookie-bytes
             tx))))

(defn handle-stun-binding-request
  "Purely validates an incoming RFC 5389 STUN Binding Request and constructs a Binding
   Success Response (`0x0101`) containing `XOR-MAPPED-ADDRESS` (`0x0020`) for `peer-addr`
   (`{:ip <str> :port <int>}`).

   Returns `{:ok? true :response <bytes> :mapped-ip <str> :mapped-port <int> :family :ipv4|:ipv6}`
   or `{:ok? false :error <kw> :effects [{:effect :diagnose :reason :stun-invalid-request ...}]}`."
  [req-bytes peer-addr]
  (let [v (bytes->vec req-bytes)
        ip (:ip peer-addr)
        port (:port peer-addr)]
    (cond
      (not (stun-binding-request? v))
      {:ok? false
       :error :invalid-stun-binding-request
       :effects [{:fx/type :fx/diagnose
                  :reason :stun-invalid-request
                  :byte-length (count v)}]}

      (or (not (integer? port)) (not (<= 1 port 65535)))
      {:ok? false
       :error :invalid-peer-port
       :effects [{:fx/type :fx/diagnose
                  :reason :stun-invalid-request
                  :error :invalid-peer-port}]}

      :else
      (let [tx-id (subvec v 8 20)
            ipv4 (parse-ipv4-bytes ip)
            ipv6 (when-not ipv4 (parse-ipv6-bytes ip))]
        (cond
          ipv4
          (let [xport (bit-xor (int port) 0x2112)
                xaddr (mapv bit-xor ipv4 magic-cookie-bytes)
                attr (concat (put-u16-be attr-xor-mapped-address)
                             (put-u16-be 8)
                             [0x00 0x01]
                             (put-u16-be xport)
                             xaddr)
                resp (vec->bytes
                      (concat (put-u16-be msg-type-binding-response)
                              (put-u16-be (count attr))
                              magic-cookie-bytes
                              tx-id
                              attr))]
            {:ok? true
             :response resp
             :mapped-ip (format-ipv4-bytes ipv4)
             :mapped-port (int port)
             :family :ipv4})

          ipv6
          (let [xport (bit-xor (int port) 0x2112)
                mask (into magic-cookie-bytes tx-id)
                xaddr (mapv bit-xor ipv6 mask)
                attr (concat (put-u16-be attr-xor-mapped-address)
                             (put-u16-be 20)
                             [0x00 0x02]
                             (put-u16-be xport)
                             xaddr)
                resp (vec->bytes
                      (concat (put-u16-be msg-type-binding-response)
                              (put-u16-be (count attr))
                              magic-cookie-bytes
                              tx-id
                              attr))]
            {:ok? true
             :response resp
             :mapped-ip (format-ipv6-bytes ipv6)
             :mapped-port (int port)
             :family :ipv6})

          :else
          {:ok? false
           :error :invalid-peer-ip
           :effects [{:fx/type :fx/diagnose
                      :reason :stun-invalid-request
                      :error :invalid-peer-ip}]})))))

(defn decode-binding-response
  "Purely decodes an RFC 5389 STUN Binding Success Response (`0x0101`), verifying the
   magic cookie and matching `expected-tx-id`, and extracts the mapped IP/port from
   `XOR-MAPPED-ADDRESS` (or `MAPPED-ADDRESS` fallback)."
  [resp-bytes expected-tx-id]
  (let [v (bytes->vec resp-bytes)
        exp-tx (bytes->vec expected-tx-id)
        n (count v)]
    (cond
      (< n 20)
      {:ok? false :error :packet-too-short}

      (not= msg-type-binding-response (u16-be v 0))
      {:ok? false :error :not-binding-response}

      (not= stun-magic-cookie (u32-be v 4))
      {:ok? false :error :invalid-magic-cookie}

      (and (= 12 (count exp-tx)) (not= (subvec v 8 20) exp-tx))
      {:ok? false :error :tx-id-mismatch}

      :else
      (let [msg-len (u16-be v 2)
            end-idx (min n (+ 20 msg-len))
            tx-id (subvec v 8 20)
            attrs (loop [idx 20 acc {}]
                    (if (<= (+ idx 4) end-idx)
                      (let [atype (u16-be v idx)
                            alen (u16-be v (+ idx 2))
                            val-start (+ idx 4)
                            val-end (+ val-start alen)
                            padded-next (+ val-start (* 4 (int (/ (+ alen 3) 4))))]
                        (if (<= val-end end-idx)
                          (recur padded-next (assoc acc atype (subvec v val-start val-end)))
                          acc))
                      acc))
            xor-val (get attrs attr-xor-mapped-address)
            plain-val (get attrs attr-mapped-address)]
        (cond
          (and xor-val (>= (count xor-val) 8))
          (let [fam (nth xor-val 1)
                xport (u16-be xor-val 2)
                port (bit-xor xport 0x2112)]
            (cond
              (and (= fam 0x01) (= (count xor-val) 8))
              (let [ip-bytes (mapv bit-xor (subvec xor-val 4 8) magic-cookie-bytes)]
                {:ok? true :ip (format-ipv4-bytes ip-bytes) :port port :family :ipv4})

              (and (= fam 0x02) (= (count xor-val) 20))
              (let [mask (into magic-cookie-bytes tx-id)
                    ip-bytes (mapv bit-xor (subvec xor-val 4 20) mask)]
                {:ok? true :ip (format-ipv6-bytes ip-bytes) :port port :family :ipv6})

              :else
              {:ok? false :error :unsupported-address-family}))

          (and plain-val (>= (count plain-val) 8))
          (let [fam (nth plain-val 1)
                port (u16-be plain-val 2)]
            (cond
              (and (= fam 0x01) (= (count plain-val) 8))
              {:ok? true :ip (format-ipv4-bytes (subvec plain-val 4 8)) :port port :family :ipv4}

              (and (= fam 0x02) (= (count plain-val) 20))
              {:ok? true :ip (format-ipv6-bytes (subvec plain-val 4 20)) :port port :family :ipv6}

              :else
              {:ok? false :error :unsupported-address-family}))

          :else
          {:ok? false :error :missing-mapped-address})))))

(defn extract-bootstrap-stun-servers
  "Purely extracts deduplicated, deterministically ordered STUN server endpoints
   `[{:host <ip> :port <int>}]` from a Bitecho bootstrap map."
  [bootstrap]
  (let [nodes (or (:nodes bootstrap) {})
        sorted-keys (sort-by name (keys nodes))]
    (loop [ks sorted-keys
           seen #{}
           acc []]
      (if-let [k (first ks)]
        (let [node (get nodes k)
              host (some-> (or (:ip node) (:host node)) str str/trim)
              port (int (or (:stun-port node) (:stun_port node) default-stun-port))
              valid? (and (seq host) (pos? port))
              entry {:host host :port port}]
          (if (and valid? (not (contains? seen host)))
            (recur (rest ks) (conj seen host) (conj acc entry))
            (recur (rest ks) seen acc)))
        acc))))

(defn parse-stun-server-list
  "Purely parses a comma-separated STUN server override string (e.g., `\"35.212.172.159:3478,ns1.bitecho.org\"`)
   into `[{:host <str> :port <int>}]`."
  [raw]
  (when (and (string? raw) (not (str/blank? raw)))
    (->> (str/split raw #",")
         (keep (fn [tok]
                 (let [s (-> (str/trim tok)
                             (str/replace #"^stun:" ""))]
                   (when (seq s)
                     (if-let [idx (str/last-index-of s ":")]
                       (let [h (str/trim (subs s 0 idx))
                             p (try (#?(:clj Integer/parseInt :cljs js/parseInt) (str/trim (subs s (inc idx))) 10)
                                    (catch #?(:clj Exception :cljs :default) _ nil))]
                         (when (and (seq h) p (pos? p))
                           {:host h :port (int p)}))
                       {:host s :port default-stun-port})))))
         distinct
         vec)))

(defn build-light-node-p2p-candidates
  "Purely builds canonical, deduplicated, priority-ordered P2P candidates for a light node:
   1. Direct LAN/mDNS UDP (`udp://<mdns-host>:<udp-port>`, `udp://<lan-ip>:<udp-port>`)
   2. Server-reflexive STUN UDP (`udp://<srflx-ip>:<srflx-port>`)
   3. Direct LAN/mDNS TCP (`tcp://<mdns-host>:<tcp-port>`, `tcp://<lan-ip>:<tcp-port>`)
   4. Optional client-side HTTPS ingress relay URIs (`https://...`)"
  [{:keys [mdns-host lan-ip udp-port srflx-ip srflx-port tcp-port https-relay-urls]}]
  (let [uport (int (or udp-port 0))
        sport (int (or srflx-port 0))
        tport (int (or tcp-port 0))
        cands (cond-> []
                (and (pos? uport) (seq mdns-host))
                (conj (str "udp://" mdns-host ":" uport))

                (and (pos? uport) (seq lan-ip))
                (conj (str "udp://" lan-ip ":" uport))

                (and (pos? sport) (seq srflx-ip))
                (conj (str "udp://" srflx-ip ":" sport))

                (and (pos? tport) (seq mdns-host))
                (conj (str "tcp://" mdns-host ":" tport))

                (and (pos? tport) (seq lan-ip))
                (conj (str "tcp://" lan-ip ":" tport))

                (seq https-relay-urls)
                (into (keep (fn [u]
                              (when (and (string? u)
                                         (or (str/starts-with? (str/trim u) "https://")
                                             (str/starts-with? (str/trim u) "http://")))
                                (str/trim u)))
                            https-relay-urls)))]
    (vec (distinct cands))))
