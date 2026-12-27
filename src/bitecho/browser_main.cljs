(ns bitecho.browser-main
  "Bitecho Browser Node static bundle entry point.
   Exposes high-level browser API on js/globalThis.BitechoBrowser and unified CLI parity API
   on js/globalThis.BitechoLightNode conforming to Rules 1-6."
  (:require [bitecho.backup.core :as backup]
            [bitecho.basalt.core :as basalt]
            [bitecho.bech32m :as bech32m]
            [bitecho.browser-cli :as browser-cli]
            [bitecho.cache.core :as cache]
            [bitecho.config :as config]
            [bitecho.core.data :as data]
            [bitecho.core.infra :as core-infra]
            [bitecho.core.mesh :as core-mesh]
            [bitecho.core.protocol.relay :as relay]
            [bitecho.core.transport-disco :as disco]
            [bitecho.core.wave-c :as wave-c]
            [bitecho.crypto :as crypto]
            [bitecho.crypto.key-provider :as kp]
            [bitecho.crypto.pqc :as pqc]
            [bitecho.crypto.principal :as principal]
            [bitecho.crypto.sealed :as sealed]
            [bitecho.crypto.subnet-broadcast :as sb]
            [bitecho.deploy.core :as deploy]
            [bitecho.economy.puzzle-ops :as puzzle-ops]
            [bitecho.errors.core :as errors]
            [bitecho.fressian :as fressian]
            [bitecho.hub.common :as hub-common]
            [bitecho.hub.dispatch :as hub-dispatch]
            [bitecho.hub.federation :as hub-fed]
            [bitecho.hub.identity :as hub-identity]
            [bitecho.hub.messaging :as hub-msg]
            [bitecho.hub.ops :as hub-ops]
            [bitecho.hub.persistence :as hub-pers]
            [bitecho.hub.session :as hub-session]
            [bitecho.hub.sync :as hub-sync]
            [bitecho.index.artifact-browser :as artifact-browser]
            [bitecho.index.statusz-dashboard :as statusz-dashboard]
            [bitecho.index.tracker :as tracker]
            [bitecho.lifecycle.lock-core :as lock-core]
            [bitecho.light-node.cli :as cli]
            [bitecho.light-node.mcp :as mcp]
            [bitecho.light-node.mcp-bridge :as mcp-bridge]
            [bitecho.net.relay-pool :as relay-pool]
            [bitecho.shell.browser :as browser]
            [bitecho.shell.light-node-shared :as ln-shared]
            [bitecho.shell.runtime-adapter :as rt-adapter]
            [bitecho.shell.server-shared :as server-shared]
            [bitecho.state.root :as state-root]
            [bitecho.storage.chunk-constants :as chunk-const]
            [bitecho.storage.chunk-fetch :as chunk-fetch]
            [bitecho.sync.core :as sync-core]
            [bitecho.transport.rpc :as transport-rpc]
            [bitecho.webauthn :as webauthn]
            [cljs.reader :as edn]
            [clojure.string :as str]
            [goog.object :as gobj]))

(defonce
  ^{:doc "BIP-048 §5.2 Slice B2/B3: Single-authority browser shell runtime root atom consolidating
  all 14 former process-global atoms (`14 -> 1`)."}
  browser-runtime-atom
  (atom {:anchor-state nil
         :active-node nil
         :ui-listeners []
         :event-listeners {}
         :event-listener-next-id 0
         :event-seq 0
         :pending-wire-rpcs {:next-id 0 :pending {}}
         :keepalive-timers {}
         :redial-timer nil
         :auto-sync {:timer nil :abort-ctrl nil :online-fn nil :vis-fn nil}
         :tab-lock {:release-fn nil :channel nil :tab-id nil}
         :sci-load-promise nil
         :updater nil
         :broadcast-channel-bridge nil
         :artifact-fetches {}
         :artifact-fetch-seq 0
         :mcp-bridge-stats {}}))

(defn- runtime-cursor [k]
  (server-shared/make-atom-cursor browser-runtime-atom [k]))

(def anchor-state-atom "Zero-atom cursor into `browser-runtime-atom` `:anchor-state`." (runtime-cursor :anchor-state))
(def active-node-atom "Zero-atom cursor into `browser-runtime-atom` `:active-node`." (runtime-cursor :active-node))

(defn- persist-node-state!
  "Sanitizes `state` and persists it to browser storage."
  [state]
  (browser/persist-state! (browser/sanitize-state-for-persistence state)))

(defn- verify-browser-boot-trusted-root
  "Verifies the browser boot trusted-root manifest from `opts-map` or bundled wire data."
  [opts-map]
  (let [app-rel (browser/kget opts-map :appRelease :app-release)
        tr-m (browser/kget opts-map :trustedRootManifest :trusted-root-manifest)
        tr-dig (browser/kget opts-map :trustedRootDigest :trusted-root-digest :expected-trust-root-digest)
        allow-ovr? (boolean (browser/kget opts-map :allowUnpinnedTrustedRootOverride :allow-unpinned-override?))
        ext (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)]
    (if app-rel
      (state-root/verify-app-release-bound-trust-root
       nil app-rel (or tr-m (:manifest ext)) {:mode :boot :require-bound? true})
      (state-root/verify-boot-trusted-root
       (or tr-m (:manifest ext))
       (cond-> {:source (if tr-m :config :bundled)
                :allow-unpinned-override? allow-ovr?}
         tr-dig (assoc :expected-digest tr-dig))))))

(defn- resolve-node-atom
  "Resolves the active browser node atom from `opts-clj`, falling back to `active-node-atom`."
  [opts-clj]
  (or (browser/kget opts-clj :node-atom "nodeAtom") @active-node-atom))

(defn- node-not-initialized-promise
  "Returns a resolved Promise with the canonical `node-not-initialized` JS payload,
   merging optional extra string-keyed fields from `extra`."
  ([] (js/Promise.resolve #js {"ok" false "error" "node-not-initialized"}))
  ([extra]
   (let [obj #js {"ok" false "error" "node-not-initialized"}]
     (doseq [[k v] extra]
       (gobj/set obj k v))
     (js/Promise.resolve obj))))

(def ^:private inc0 (fnil inc 0))
(defn- derefable-arg? [x] (and (some? x) (fn? (.-deref x))))
(defn- deref-ref? [x] (or (satisfies? IAtom x) (derefable-arg? x)))
(defn- deref-safe [a] (when a @a))
(defn- active-na [a] (or a @active-node-atom))
(defn- persist-na! [na] (persist-node-state! @na))
(defn- node-privkey [n] (:private-key (:keypair n)))
(defn- err-msg [e] (or (when e (gobj/get e "message")) (str e)))
(defn- app-grants-state [] (or (:app-grants @browser-runtime-atom) (artifact-browser/init-app-grant-state)))
(defn- ls-of [a] (:light-state @a))
(defn- ls-get [a & ks] (get-in (:light-state @a) ks))
(defn- js-err [msg] (clj->js {"ok" false "error" msg}))
(defn- p-js [m] (js/Promise.resolve (clj->js m)))
(defn- res-js [resolve m] (resolve (clj->js m)))
(defn- current-hostname [] (if (exists? js/window) js/window.location.hostname "bitecho.org"))
(defn- js-opts->map [opts] (when opts (if (map? opts) opts (js->clj opts :keywordize-keys true))))
(defn- random-domain-secret [c]
  (when-let [grv (when c (gobj/get c "getRandomValues"))]
    (when (fn? grv) (let [buf (js/Uint8Array. 32)] (.call grv c buf) buf))))
(defn- pending-offer-entry [sid offer]
  {:offer-id sid :session-id sid :peer-id (:caller offer) :caller-pubkey (:caller offer)
   :callee-pubkey (:callee offer) :price (or (:price offer) 10) :burn (or (:burn offer) 100) :epoch (or (:epoch offer) 0)})
(defn- active-privkey [node]
  (or (get-in node [:keypair :private-key]) (when @anchor-state-atom (:privkey-bytes @anchor-state-atom))))
(defn- browser-self-origin []
  (try
    (when (and (exists? js/window) (.-location js/window))
      (let [o (.-origin (.-location js/window))]
        (when (and (string? o) (re-matches #"^https?:.*" o)) o)))
    (catch :default _ nil)))
(defn- parse-pointer-text [ptxt]
  (or (try (let [j (.parse js/JSON ptxt)] (when (and (object? j) (not (array? j))) (js->clj j :keywordize-keys true)))
           (catch :default _ nil))
      (try (let [e (edn/read-string ptxt)] (when (map? e) e))
           (catch :default _ nil))))
(defn- attach-read-auth-headers! [base signer pk m-str path subnet ts ep nonce force-v1?]
  (gobj/set base "headers" (clj->js (core-infra/sign-http-read-auth
                                     signer pk {:method m-str :path (str (or path "")) :subnet (str (or subnet ""))
                                                :timestamp-ms ts :epoch ep :nonce nonce :force-v1? (boolean force-v1?)})))
  base)

(defn- resolve-direct-node-atom
  "Returns `node-atom` when it is a derefable atom-like ref, else `@active-node-atom`."
  [node-atom]
  (or (when (deref-ref? node-atom)
        node-atom)
      @active-node-atom))

(defn- send-error-promise
  "Returns a resolved Promise with the canonical failed send/broadcast JS payload."
  ([id-key id-val error-str]
   (send-error-promise id-key id-val error-str false))
  ([id-key id-val error-str delivery-fields?]
   (let [obj #js {"ok" false "seq" nil "burn" 0 "error" error-str}]
     (gobj/set obj id-key id-val)
     (when delivery-fields?
       (gobj/set obj "meshSubmitted" false)
       (gobj/set obj "p2pDirect" false)
       (gobj/set obj "peersTargeted" 0))
     (js/Promise.resolve obj))))

(defn- format-statusz-node-entry
  [peer res-js]
  (browser/format-statusz-node-entry peer (js->clj res-js :keywordize-keys false)))

(defn- global-crypto-subtle
  "Returns `globalThis.crypto.subtle` when available, else nil."
  []
  (when-let [gt js/globalThis]
    (when-let [c (gobj/get gt "crypto")]
      (gobj/get c "subtle"))))

(defn- opts-obj->clj
  "Converts a plain JS object or CLJ map to a keywordized CLJ map, else `{}`."
  [opts]
  (cond
    (map? opts) opts
    (and opts (object? opts)) (js->clj opts :keywordize-keys true)
    :else {}))

(defn- canonical-node-not-initialized-promise
  "Returns a resolved Promise containing the canonical wire `:invalid-request` `node-not-initialized` payload."
  []
  (p-js (errors/canonical-error->wire
         (errors/canonical-error :invalid-request {:reason "node-not-initialized"}))))

(defn- safe-local-storage-get
  "Returns `localStorage.getItem(k)` when available, else `nil` (swallowing storage errors)."
  [k]
  (when (and (exists? js/localStorage) js/localStorage)
    (try (.getItem js/localStorage k) (catch :default _ nil))))

(defn- safe-local-storage-set!
  "Sets `localStorage.setItem(k, v)` when available; returns `:ok`, `:unavailable`, or `:failed`."
  [k v]
  (if (and (exists? js/localStorage) js/localStorage)
    (try
      (.setItem js/localStorage k v)
      :ok
      (catch :default _ :failed))
    :unavailable))

(defn- simple-js-error
  [error-str]
  #js {"ok" false "error" error-str})

(defn- inc-ls-diag!
  [a k]
  (when a (swap! a update-in [:light-state :diagnostics k] inc0)))

(def ^:private effective-dev-subnet browser/effective-dev-subnet)

(def default-bootstrap-nodes
  "Default bootstrap devnet validator nodes for browser WebRTC connection."
  {:node1 {:node-id "node1" :ip "35.212.129.138" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node1.ingress.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100d869c1cc916523907f9c4a44b6c9963daf430a08d9d15567b017b6599f87e086" :fingerprint "80:60:37:04:F2:4E:17:9F:74:E4:51:B7:F2:6E:09:3E:87:B8:5E:A4:8E:CE:96:85:67:04:61:26:DC:45:B0:FE" :ice-ufrag "b4441963" :ice-pwd "37034e63f401d5278ce54927"}
   :node2 {:node-id "node2" :ip "35.206.120.143" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node2.ingress.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100592ab794dea07da278ef3853e8cc2d2f6ac5e3417eac80d93ab01e1fc61653ba" :fingerprint "23:17:EA:1D:5B:8B:C5:45:EE:3D:3D:F8:9F:19:76:2F:16:01:0D:21:6B:C5:2A:F4:04:F9:E5:0F:1E:82:CA:E8" :ice-ufrag "c48dae22" :ice-pwd "93dafdeff26d5d03bfa4411b"}
   :node3 {:node-id "node3" :ip "35.211.71.139" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "node3.ingress.bitecho.org" :ingress-port 443 :pubkey "302a300506032b65700321007b7f58652a2c26b4180aeee45ff12f927a45d92e00fc3462c5d854f6203351f1" :fingerprint "31:E2:BC:50:07:B8:8E:E4:AD:D5:4A:10:0C:DB:9A:EE:B2:B6:FB:ED:63:AC:00:41:1D:74:B8:AE:89:37:3F:CA" :ice-ufrag "f124b906" :ice-pwd "7335f53ad8ef472040cfb48b"}
   :ns1 {:node-id "ns1" :ip "35.212.172.159" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns1.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100cd5be4b2c2f08ac78178db2e8f7d57ea3e01b09373a18a15c17f64294033ce3a" :fingerprint "09:BA:52:D1:48:79:37:34:9D:AE:F8:61:06:9A:CF:5C:4A:16:BE:82:C1:A4:23:F3:06:01:36:7A:31:58:C0:07" :ice-ufrag "78bed216" :ice-pwd "d436ccba8f39acf45fe9a137"}
   :ns2 {:node-id "ns2" :ip "35.209.253.119" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns2.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100e4e5921c1b4bd6444da44493d2e63fcb916b91dad7ad32f10e92d850c8ba501c" :fingerprint "8E:74:B7:A8:69:9C:E6:9A:B9:ED:44:FA:CB:13:5E:AA:15:34:79:46:93:52:F2:39:42:47:1D:F6:15:51:6C:86" :ice-ufrag "228a3488" :ice-pwd "d2611c1b6e7c0ef108457a8c"}
   :ns3 {:node-id "ns3" :ip "35.211.30.106" :port 5000 :agent-port 5010 :agent-tcp-port 5010 :ingress-host "ns3.bitecho.org" :ingress-port 443 :pubkey "302a300506032b6570032100c9cee982d272e9761035aea742378daebf06e20bf1edead46254c8c8b0c90013" :fingerprint "07:E8:5C:30:B1:20:B6:10:D2:78:7F:E5:7E:60:D5:47:74:B2:F3:AF:2A:FA:6E:B7:CD:3D:F1:CB:92:48:0A:5E" :ice-ufrag "155e0342" :ice-pwd "b2f54d989597ec7a278a2a61"}})

(def default-bootstrap-descriptor
  "Default devnet bootstrap descriptor pinned to `config/devnet-w4-pqc-deploy-authority-principal`
   with embedded 2-of-3 W4_MS ML-DSA-65 `:principal-proof` (`:issued-epoch 0`, Gen-2 seq 17)."
  {:network :devnet
   :network-uri "devnet.bitecho.org"
   :domain "bitecho.org"
   :authority-pubkey config/devnet-w4-pqc-deploy-authority-principal
   :issued-epoch 0
   :expires-epoch 1000000000
   :treasury-pubkey config/devnet-w4-pqc-deploy-authority-principal
   :custody-pubkey config/devnet-w4-pqc-deploy-authority-principal
   :directory-pubkey config/devnet-w4-pqc-deploy-authority-principal
   :stewards ["echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj"
              "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d"
              "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]
   :steward-threshold 2
   :principal-proof {:principal-id "echp1wl86v6ealhun3cau97kh63duexkp2lcvtk76xf2frp89lqgk9u5sn6z5m0", :signer-alg :multisig-mldsa65, :multisig-descriptor {:version 1, :threshold 2, :members ["echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj" "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d" "echp1y38qyhekwr27tjxvx98lns8zr40vpqe0sgsmzqyv4e04w2gmtfqq4k4he2"]}, :member-proofs [{:principal-id "echp1v5v94hphzskckkxtpzeat7hzvtupkdaem9t7yq4tnzmr0ntvdxaq79hk6d", :signer-alg :mldsa65, :signer-pk "4e4f7bc02df1b9a47e8a15399c254ead5c50b071efc7e90efaffd5234cec6b60833e01e7c5c1c9ada36420096ed32e7ab7458d2590d519cb1eab3b0c2830e34ad1dce36c69f872399340aa8871478f23adc93a0443879eab3ce470d37519f10699e59ad9ed4d4d29c1c0ad8220c561e13210e8ef594fd2babc879f37d23a03d97c49ae428b80be0e994a7904aedf4da1b923ce1a17ced6409f43810e50c424c0695b64b86b1c8529f41384296ffed7917fc70ffc5cac7e103372f277e7f12bbefe5d9412c4612ac5ba5e3d130f946c6a64dac7859027b265cb84f5d739a5a152da20d1cc95b289a0ec4aab609a54157fbf56d9e4f5a6c3089f1db46e620e819d78cae909599f3d1d721884438ff5861cda4f53130447b3d3fb056a95ddc398024273ef9981a5eb522b6227f346c62f9ee18cd9fef0fdf9ab37a3dd39e1194bcecb078d616a6376a87677d662f333cf18a94761e69d96e8f21c69ecda2cae55b95a16fd5cc05742c2247096fb529c954170f30ba4eaaf4ed390dd053ab72bb21a8b6a8fd25362f8569bbf70e3c56aba0b983bbeb400d50a2dd9327f75be4c4866edbe7f9dfef4d058262dcc6926a55d468de96b7395c908acd30ea6708d342acfb85fa717b563c4a5a5f1b278d280d1983d585f9b8481c239434048054b11c4570499be4986ba7055fb0418d83c0e1c131d2a153cf9d1e5add58dc67e8e68320d07e3a62cf981886c92c48379dba4c787877e71b601869286e4902a236002a7934fb29ddca2672cb883b3f4f20995195efaf21479661d7bc2bfae53b636de2850425ff0f98462c13cdc4fece6723875c36188c872e095a0c220d5302b6b38a85adf020a8a708ed2f7deb0754f1687177f43858a328dc8df8a3d4e1727dbbc4014623a71527f223b3a1f07f9cd09008bed789fa0181f6688216f84ed5f8c7938e8b0f67cdd387ad4eb7ed795c066fbec148ff3c308d717292092f1571768517d11e795af4b6f8b3665de7d6024c70d4498909f7aec55de0bb2617ef0dbc3c438b5638aec2ffca38b57befa95c14e871436b7ff0a6c0830b8e1cb82a4c9d831e0724df97ee5308c1956d5d4b3cbd967e7a785cb30cbc9672eddbce4daab2665c92f25588ff85c9070cb45ff53b738e9783328fc1fc52e6558a55631132a324703a034c0ba42bbcb7c5dca25ee892267367b90c584bcad874d94a5e366c3f1997d7344dd8a7436d693668f5b98e39df496121fcbf4bf23793bac36b1f76b4caf8198ae2b379101c824c53ebaf1499b2e82bcee3cc79a6ba0b5f9acffede7ef18701d3a80a9909085b9ae7c92b4d2785bec014f4347fe1d91a88a6360371d36431ee7d68941b4ca194f200971e01f64fa421ef6590a3f7055d0662cddede986b323def5c436dfb0ff537dc7c40482bf345bd953d6a9809261129ed8f97d480b5edd100d2719e8670794454c9352df2e08e12b64adb94fdb985b59f5a10a7ff15d579458a833555d1235de56b9dc543e15e7d882a7d3109ede198e6b8dcb15be43b0023180e1ef21826389e8b4ad245eb6b0356153c2a4fc7d24135e6e87593d39071e0f1ea587fd910c7b6e777c005b7d28f05b6be1acec44d85747ddba5d6f64363c6c315665de791ac57283c21e11cadfee4e4a99e95444183719433e706c2950eb26cd7a4dcfea247c04c22825fbe8baa7a589278af813accd382b1fd717c78d344e8d47c84914a600843e4a92276a987d98fd74d1dfaa0e78a4f2d0a15dcaed136ead6962861e767ef097ba354f59702fdab192dfa9492cdb3839ef5e833fe9307b62c9bc2e1f44800e9b40b6c761d2bc62c7b087e37ebf5bdc936341fcb2f11134b0c367260671ff6aeab793b67139ac0fa041fbcb4a732ed5a3a4bccc489e9637af0ed94f7a1978bea829ecbda90329243640cc48b2931fa847fe9aede29ea9495cb590dd098d0c2a52f2e40f71816fe257a08503aed56c11d5569b8190ea10baec040c55e8318808d6206967cb26bdb87e7feec65af5033c9c8fc4fdb78d36c6eea49701c16e33520e8ae1d863e82a79c803d7066609ab9f50ad3fd557727f3f30aeae8ba5fdf71762b229a30dfe144fcbd58f30e801eee694a7012feb327cabb49fd6dff13a79ead9255888d552512f4a03b068d2b9f014cf23b68140ddc31c7dc1055a573ad52de247d17221d595598610d522fff292b88185b75065336471d38eddb7ce9ec0623b1208b95354644c0f460ca48cb00e89cc7a40237d0a40d2ba08e04273131786e9ceaf36be345133bbd851be502b615ddc402ba8ac7e5e7674387dbc8ad35727774dd39d28e9b4ef669f10e11074ca113a362cfe7884102967ac0227f654a049481f5c53b515d6235e8a50c6f2d002e89781f19cf2376944ba0461461e029a09a54a2a7ed274cdffe25ca141c758204895f3dcbeaf589a3ca9b1d3faaa406613a5b1a9f3d2a66f9e2c8b4e819780a0118464c21423505df53106146b7c4369c702144b4def501ada73b56481a8ec5900e980700b1c90d0b6a41f7596825cd1d89a1e5c3e91ae7d8b908a6c70d76c67ae96ad991f4f0d9ec3b14175a6a3abc91ef5d57f707949c603a5506260efb956cad8db4744548df36620c958b90d4d03ff4c1776009d78aa7ad3a1d5c6066d8aa50dcf621c7155622afeefdb72d108f97e6598e00e2764c8cc4db1045ec7d242f84afff5c93273984810b287a8bb37908ec3998ffd6beeb31f4d8314f841a1280445fcd4dd44d817", :sig "e504614c27472329bb75638e50190019f42761e1b302f31bb739419312865c54404cd588c289ac80a3ca1ee588c867a82aa1c1d7a7d5ce82edacdf4c498080a2f73e7648c706f211bb0e9dbe64be4d1eadbe5dc8279b6d0f7b72911bfa1c5befecdfab01e8b362542d544b63916ec4c237ffd0c9e7e2265ec7bfc94440ba39f857d91bb14f7b7dbb59c2145d6fc9512ee2bb4cbc9fbc1cca27f13e9209227baca31771ba5e76e0a92c4eae88fd0b160c3ffc932fcdb9223b1c90cbb627605d7fbf9ee3bb1c975cd892f5a4b0e2149a086a40e66335a5c6c4c604d0045a251d29df9c1a9a60c780edd7871a0a5b881d04541ea234b24e31852f075281558ad80c75828750ac4d160ea591b6ddf7d168d7b84768f9d842c1341a95849f2d0d18452ea78bb8f098069dc5e29c4e0344a5f83ab3710fb9ca8c516916e8bdece10d096756a5b763e8dae25968923c2be55d2637568fd59a2301d9b7866e238f884962eac76117d125ed8e2eccc64e1256990edaf02db0316486856fd763646a98e8f06f566ec05cc7a90c28365e8317b946186246505640bd4ebb8de757aa19d8371e5b1051e4daf92863c3a6dac9f874ea6ba331c7e20a4287bd41ebd4a86bd298624cfa1ff787aadca1ce366db014f6ebb6eb125ec117d70ff39d132b4d27766d5351847d9489c7b29b47724cbe8bcbc3de83c1f0fd437acb9befd9f20ad134d29fde0c4e003f6cf98df30e65f7c37b53a22e40be1de646b8d24b541e77b701b50ccdac3044d566142f56278f48104ab7d9471ce4d44579bcb677db967405d6bf96ac6e4e8b2627bacdbb5a335c0a3e295991034b6733af35b4b3a4ef0b462bb1a336cd6e461516909c425eebd62ba0556c516a370449a7e6c917a9837ef3f986081c7551dd3141c6123f58bc9cbd1892f7ad07fe6b8768c01e3dbd5fcac501ddd3d740bf49e56f3fa68fe394f949737ea6ea9a04c62c584ffe64fbf5fafaaacaadc7078e36e1073001c218d3082803d0bde1f4dd116601336457f7aa5067b30da884220b5ce337b320e9b04e9ec316c6e364def4cf3ef71c9121ad054b05637a95f448c3c0d55d4f674fe934e22f916cf585ca7b7cd090da54cb860291e263db7aa35155088dacd46d9d2d4a6b58ae2002c1bd655b847d71cffca26fe9610912a52c0a4fc732d242caa5d2ceb422c35a81e5806701f5b95a5ad6c0c824769c303b3e3b9822eefcc9f18107e4a10822579fcca09d3c75c3e3fbb99154c5dad4447865e90b0f5fbe035f98b7d68b64634c52ba04c437203bc5554a238a366bd6822c076a5f996050b95f7dd2a2de34643378d4f416864f01db9a6c607a1ffd2461103f60ccd006bde81a866b80c92c4a8f152e8082989bfb0f8ba559bcb1bfc8bd1c1cb43e9a4e8dd69588f461a01e50931e90fadaaaa3b681dd7b6a339a3787e33e1c843fb08f51f92ebc586abeac7643178f2422ac21622df12b427486f642a631a6ac8e59f0891cb39fd4b262f648c146e34eac9ec67b35b1e5a596d0340400d566cc41903ee93d45f0cb38ac0ee4c957634993a0a3a567d62c6af69cf4130e27fd156ba46ceadf8598b2d21640330345c7ac28d74bc92139e23dd8ae611ea0355bd9e924ca03f388d2fb824e9c2b6febcb7e638055620d8f05c255c3a488a7e74399af511871b4bccade3cbfd980969e3fad0e1bac9e630e5dbe7d798b2674f5943ef14f17d360137d713510e2cc0a91e518cea1e89e14708c958518ee1d29307fd7e13b2d3bed98ed228c6df4e4ddde73aa891023fc307fa333f237f1a70a69f9aa291af70898cc300189992dd071fed2745b36af841f2375f55a42ed7556eb3cc36afac816f52a0b7d2ef643d91d3d36d2938cf4730b5e9131212dd249d3d2cb08b58f9b6b1172827cf12ca1921d084aec600d0dff5f7bb771ca328d33b0d24afd6e1dd774c43989001433cef211e6574e970f4585f31994e1ebe81df7813e55304681d6c41afc78b1172d816898fd35bbf49270e5dd5ecdd1c737b43ab185f704f7019d920fea2172b349b441a1179567accfaf5c1a720f862cc7cdb9fb07c688f40d52e4c38b5142d2266ddbd0803202c521abc1e944a96dd4f471b27fb0bf715ec0a1f2c6b306f60cc57c5ead5a14a11f265d0431894f3a7ccd08659b309e303d8597072b31bea69a76e7fb11c1fca23d589d0ae0fa81d90db17ea67543c2ca63890d2edcfabe6ab927f417e7bf2f84b24e66d45cb07930a2c21c70af198d4ba52872840ee9e98aa5322cdc29a7e1c551c25f3d4a0d4b6c4be1b8692d11cb088e1d101f7277b4c41821cede28a522cbef101136e76ea0e307e6e8eb0fa0cdfe9b7ea16d434dd7f650647a3493bb1f91514c22f594c35f8357ffd3a5067f6be3048a65f750c709e5a1bff9cbc74fac1bb907787ed940e668ae65a8465320c83f50efe02e4dd7a34078b12d6aed65564ec5c971942c96a09c37258f945f599b3426b4c11c8b0efd459f4ec4b39dd53d7a117249d67bb72fc7bf3c2f45d4a1401f41578296b2765767c122001760b4b8372602cee087c1b1022a69b324cac421ce8613cf4913f2730b2038df2274bcb5b215b21db2806bcd3f9ad4bc0e04cf487737668bb6472bde4e90da2e29ebe235522980965524b87a539ded5f7f45ffbc509c8c95b30a4027855615a7f8c072c73278b370d9d13fbf4bb07ee675e30c106a089ae88c2ba299b8561b63b6391897d3ef2ebd77b2ad149e8782fda15b1c72e5cc8b6515e9b8199a0044e1e8077ce7e8dece65bc74e8cfa4b47fef1b3db0f5d02358441ee95362a2ef73467b3d2603fc5edb5858e36b6b828e7e7ed8ea0fa5242ce723b48fce5f5326c88ffb4aa7cfc1df87f4eaebc694e56caf9861d34fb390aa5b7bf17f6d27363ae9a5dff914a03c8096bcca63ef6768cec6712d62e3a634ae9928de9bbcfb220be24891a1ef7c5c7cfd6f5bbd473bed0473ac0e8986563f30d2ea8a4f1d3c599a9b4488ed5bd891590af5bd423ec6b5512cb23c51adaf45cc0dc9f52cc035ad676de35ec8e6ff40d701f97ef095efbe31c6dff9ec49696fe349a21e6cab38050f171140d3b64a0a7469d1e8f555f7f62822272642052409075cb7b5f47c8b055894ab0d67158275bb6291756c123475e4a079a2538c6fdb3874e6ce58acd337a422a58493fc60aba089e1768779ddb287f613cab1874cf40f04a5e8d4a5f43621a6286101ceffc53e170087d9fa0867c742de56c48ed9c69dd2a0eb78068f2f0bad8f5a1001559c639100dae7d0fe8f5d36e7e4bef13dca48922777de3d7fd391a55a733b7ca6fb2d8f9d587c25aede9c0b780bb270e5d912c31bd8b930246469bf4ca2af6ea7459558a7c7e9dcd5cc04f53d5905a9075f595ddc3da2b5a91df192c0c8c5afff40d2ef5684e7d8c35a6cabf6145d9e9368501f776f575786b39ce15f9440124fb17031ffdb752e3b4221754b2ca8af7a39fd76471aa93554ec97335066ef9d872e21e25a62f4ea656d2af3fd8e026637a390d33a0a7a3a89e42aca7b28d6f704e56da9582bc859de0ef1302f4dff4d410a7754c0d913860e8cbaf569f11dd5526c10550b81c13a4948d2c8f73a7b8bde17d0395274e33afa796b27b19a84f5b9a41e02be7721fa4c5477184468bca0e64daf8e541a5cb5d5811b0e4ab01218e6f11d7820931022589feef693d2d422aa4d9d8ed76bbf9d55c03418dab2f9e20641aff1dd2058379cf95fb9ad37ad47f29ccfc721e3d4cb584c2a4b2da532bc2c8788ac261a51d9e2d45d1d8c1b188f63fbc72cfd6f9e6daa874fcb58389f51224b01ee4132ccf201935e8f310273306a1c660811e297279727c8896186bd513fdb185069cb737c8c3a4288d1dc8caa0e2bcf12276fb453a81419f8c6af1d8321262f93a00bed16e5d886ce50666260e3e4f1cf34da3e9b5ca58ee13a3c98001ceec3d6b817fac81f296ee0e496626d69a9d81442bb5e60c707ad5e90a1ca35de1cb6227a875fdb36e64790c3288c38df808363341da5be78be37fbe45cbfde2a4a49a7a6fe9ea1d68cb2410bc97b2c67ca24dd74974e3ae411a213a75a455b4343ec4c16921b38a3a162422358a01e94e7e1b02548a34963cc50773a162b71d9b995922ab638713ef0662fea53ef7d66cc76417080a3bcb17cc10a1bfd2f81d3fc1034f48653525649a13212ae2ff201e3b95229dc36d8af9347f23b552ab8b1489d0f675c4d7e15f1e05de1564f8b28bf762943d13660220b4a9fab36deed6c043cab8bca5211234b7d2e456239222031eeaa155910bc6b0267d00e252a4ba55faef484da57533d3cac6f2339cc795875cea1d0b0edb24d2b1adf20673229253d02a87fa9dd12062ae8c16498bc00b8f7ee8d092f37a5a7f47f8981b267fa59e1cc4506ba6dddf621027f0b219b57d1f6086f54a7bc3c820a49359848d7109b40a0ff9dc291af33afe9e287661d9b2911e07f78cd37b90c1398c1e08e8c94e45a237b7e7f5cbfd5ffdd0610cb8f82cddf1ef7cd0a2a098c8a9243fb4c21a583834bcd81ccb1458e069ec0c4a45b4a9cb02b71a3c9c20198ff78b36e08b33214868ed8dcf0fb03cbea2b83c50709122d831543748ccb6386dc0000000000000000000000000000000000000000000000000000000000070a0d12171a", :context :pointer} {:principal-id "echp15z835s86n09lwxtf5hrfkjquka9pjn594ahlg3eenmt492p096xs7p33mj", :signer-alg :mldsa65, :signer-pk "91758c3b7cd51884ecf71594d976775e4462a60782b072f35dd165a33eacd50adec09b8598785078d7eea90bf1caa01834818cb29adc7b415878d2615cc4133ff602966d7ecac517929cfae3211999bf96037af6f06ce500d0717cac87cee88b79da182fdc388df341f9830a4154da2be2f0463bea4fe5603b2d86cdbd249e49fcb1eb34410e5fd53b07b6e4a7b5536959ae8756e695e2ade40ca611d23dffce84ac4ef9943791a634228aa58474f4f5104fd216336bcc34a51b0437150b6995ebb12d73a5528294eca737d59abc74be95c6da5a03496cb7bbb42b7006b6950dd03551980eda76839cac84a4bd3292c61da5c79387856a3cf4a3b145b6fa74b1e4e2e1e908d8e8578ac178de163919255ea7bf26087bd51ba0c7f27d232101e707eda3fe0b956774774ef28c86cb01636b17e53cbb2efca3d4afd4aa96d9c8636592fef66764f2eed344ca36a34ecde7e139197fa83b9882da75c5fb92555a6bc550008ee4207cdf93936e92546858aed2f742afb281632e7d1f18e4224c32fd38988d743b63ac08b899d96f9e437aa51ca4d19b167e090199b6e681e61ce8deb7fe40458e1ded7e93d90be00ebaf473741fe27f2971ad81df307b9c10cacc7b03eecc49e3cc167d4bb19539f1f4d7c020519ebe54f5a4ce412883e66a3fc365a25be43a647d9555ad722dd0ecd6d801bda2da69987406ee66342221c78bdc487134fa5a2baf93ac4f55629b10b8cb57d3aad2077c227f77b703e2d140fd81906e1a87452c4ea7e40958f90a2d5ac180a3d2ced4368d6eccb538394ce61ad8624508dd9616c6925b0e051d6b98150543190b3e7636a8efd0c7f7baf8506df9e34b1bfd4b9e4c006dda3944ecf43b697db825c6414d27b35d78cef495a0190b25fc7bb44c28537ab8fdacab225f332ed01469ddad4b7f6ee94b80fbe3231186d8c4ca9f661793d332475fe7c404982e0be489cd249890cf264038fdaaf5f24ad9db47b84d436b5dc39a6a5235fb4fc432146273f5511ed873f8be4bd87bc153114a0e3117a8b2a3b6af6d6bedadad55fbe15c28c262f41dc3723ceb3c0ecb56bc45823cbdfefbebcc47d3df1ebd3bcdbcd0cd745660c08240d8f281eecab943a6ea2832358ecb7e814905096f669da19195a6f375a0322f003e62c322e0b2c85153f147121951b74fd23eab69f4c4f676bc758b3fb918cac4711233c06bd9dc2e3b3a8aa3744c65a0c934e3528ff2ffe53964855141ae51a3194a7d634219b162d3b4cfff223b8ad4ec3767e39ccab0cc7573f0aac52a75ccf4709fd3889dfa885f41af8e35f83262d469e5c845750e6cc8bf5d1bfa5ec60a7944ffc006454f98873215d486131e37e6bb6a89eb507099b16c4431924788354709b6594385b1fe2f073f75f1eb1ffc03c5c4dc1946120181c4260f08e2a6b6e0a5d466c9c39490807aa8c970fcba46fb7eb49f95a551ca6eb904788e5e257be4a425bd4fd3cbfd80f2c930c3e6176c6400b8b3f4d27d2baa52732cb798db5baf23a05a3d23cc4896da63c4c1cf16b7e9c85fef1f923bc2714cd9373792e36696c2f5e3b4b8c27832cfdb67f731b29bdf46682b3a5d6d1ca4491776cb379058073c74d5840e241f8b4431bfa10e0447c7407e85636ecfd8f862e56c488ae35d1d71286f9e822ae6bfdcc1e3ebb744878a72dfb76001d10f9f2729e9cdf8dbe13d8b4471bf7d1facd67f08172e8e6200051c3a65cdbd9b95b9cfe5e02f20509988627057f665544416c6172a5851214220e23adacf24251a3ae871d3478870dfba37ea374a798906f5db93ba1f2cc4970d89812890180321f7b2b651833355c92380e335ec6486fcca953d8cde0c6169461afb80eba512034777d7e69c62d5829265a29661a0b021f0551c2646fb0d818cd38b4db74392c5d4747cfb337dd9a1026542a826f15798bcd59c63c635282aa309e190fde5f0ded00af1281247ed230b9fec467915082b193bf5f95660d58c408de27b2ee5093bd2bcbeaea475dc1b76cdd96b1eb7a55a88311140e866a427ba7d2544bb3c645947bcf31ef3c3fffe585a7c2a9fea251b94f6e183331d38fcd0df36691dc37f4d3de918a4fcfb00b5dca5f6f35bbb7bda7f351cb99adcb8d32cdd9d3f6ef507b9201decd13876d0e6de9e7b0a3fd8b0cb6eaba7b1f444d1331e9ce389d13b6674f3a6d832042246931b33143021ddf7265695050ea7c4fdb9a27811e41a897a4f5c6f79e182ec04f151726a41ba61b53de6d85b73a1d7d7cda51f707312d46b09a555b0d12e86dfcaa33120ec85474046b53019f38634b57297cf132777b89137a2eb706bd736c61f128f10dd0fc58a8fc1e8c6de33412d6a99f4972dba06c73e7337c5283771f5322d80d490ddd669fa03eb7ea49f132178f3617ad4a93ec51f89cdf0972d13454f150b236b68e2f2a8637cf539ee7b91293347f125c314fc9fe164dfddbb59e6554ab05feaf21dc5ae985987d0718c4137821f5756a89837db752c738eb0ebe5abde93ca6f1cf5343aa3e40c53045697cc20712c02949420298b6c2dfc032e8249ef80e27e77704638d50ef290dc80ec8c384025c198727c1dd9c2a39a8ff6cd97461d4fffff38d588ce637c9279d2c9c51639dc8c844716dc65efe264614046287de0d5171c08541373b856cfada3fd86fbf1e75afc7d03a366a2f68fb49ff63f577c5da50a11091c3b4238b64e3ab0519f72a9472e23f85963f9cdd5345dc470ac245cb9dd8df965", :sig "3275c017f77be7c6bc297231366778202cea41a514010fa9c213c62586c09855b0d51252ab2d3d6e70d91806ea69c904930b3182b1f230434e98e1ff4860927ff313ea322886ae85078a0c834671e5937abff41df06b7f08386932ab7433a055231862d4a7b62fd80682d21cb351f05ff47b78749ff771396f53611bf5fe3b7e754ad9496ac6d43f8cf0896e5d9684687284d09bb416ef4d008aaddc24d5ddd1433dcec488054f2a890d719298895ad2779ae71b72922b4aabb4aaa64f97a38cae4c04e6f465d304c996a76adbff3b32b5f7b94216f3a342a56dc82ebb67f518614f90d97d541d776deb91ce221288de776ad0d3e827edf99ee5063316c96935b62d975f6c78b2567b08a01d556e9f6a804af8d43f2470b3b25aa3e54070660b04b5fb2cdf8a57400ac21ac845118fd35c143c605252e697819795a0685e90aeac5b359c7a67042373222aafca62f02255968c21dc6546f32187748feec3a566f5f7661d450fd50f1c739730098e78b15365c504ff9fdbefdc78085f170a252eabcb83ea2b800f1fadb4633535144f7af69d773143decee677bb434b61230c872ce8cc49e24349efc0fd2b472eb52401ec8e5b0fb158f0429cabc64bf0b151da43b835601bd678cb6ddc68c773b4110ccd75050bc3ef6f8897473de6a41fe917cf3bf0b271277107c67d0881e85710890b07faacd8c3107051df2e06d2635b8d6866ab499b7ea6d2b97dd6f55aaf7d89a38ecaf4589ee00cde69bfb08e3a3bad0479ceb5e89ca2afaaa242cfb10df89926aab172101412d38980bf663d54c19136dc397a86ca0de1cdf266e3cee6ec55c6b81222a673f8b028f0ff1b26ab03f89630a6b4d258a609da825b79d158a7a553ce0794386aa25fef96de605c008a77126b6aaf551196f2ec57ee7afe40dd622de1b175e2c1a3efdad6e9cd53eeee3bb7644c976bee2ea4489119b484c9e414d51dea3cd9779ed3ccc85f0ad9ea489b431f0f4eb81beddb0bd9d90aec2b1350c6eb666c9b699c1e5737861d480646d2c927a5a6cac20b11a8a3d111749d069b58fe39dc88205dad776e36961521590ebe723f627c1346c4fd8dac33b90c732b92c56e7f0c5cf15865e404654a5007bbbce8b32c4ccaff7341090ad5809ce1b66830e8ff879d970f1d56baa84532643d23749c4edb8292313881e259a6e20a41b6af1b993702e2947f297dfa6a7d40891806e830641675e9bb9bdf42f36ee55163cafd280273890db872faab1a7900169862dd8e291d3b24ae4102c4e6c519d4c385097ef4ebbcf467e3bc5183b54a1fa87491c945a2ce8abf942f175ce6a973877b475d25d7314cf5ef1ce9fab5441c1ba8ba6e86107cf12106c5624fcca0e5a22d4f91b5d7d16b3fe16d9a5928a7b1e39a7eb972e26efbad9790e6218702e25f04d76d931c358427c15bb2809a36b7a2c6ed307ae072cf3763f4d07011b0ca5b2563ff84fee1b18dfb3d1201ad73b8f7745495f1affa7d57d4d8f8cd4436f915e8dc0968974bf5e5e48155f4258a68cbf06fee4dc67b4271dba7105239a343c7a8bf84c06db9e63ab762e3191508f183eeb6361f059f0d810b52ba96f756bc8489aaad6ee824adf740e19241b5b402a5f35dfb88b2aa24fae5d2f5e6c6846c8c7c98f04b26df60085091032595ba2af41d886f4d6a77f075fb397e1bd64366cff3df3f2c545888cbe5d5b7151d1182dd0c3cbbb47be748bb6be129a281678fe4871be9fe8a4a236d99711e65b906921a2b90d49675b318f26263f6e84e3f41e8145d93beb1824d15145438a84ec1680a04aa950a1518ce0f5da3be3387076dc4bfed8914820c0d9ece8e643563f590790ced30a591e105969387268110b54044413b1878993769d35a919f0889e248bd29147f2c76f2e8ee796bce8833b8c032acfa1e1fb6bde9d181e7de367e2ab3444abf2d975fc32d390e621c7c41e2e1bb89ba75d07cb73ee8ed98bf4027966b71147a4f3dc8f49b4aec76fe14e11dade8424d87095a603c1a325252df5e319c5c3db24e20b1a8a02395b0249d614cfbcc89d6fe7edcd739369c530d5362897b694807863c3d40b4d7727cbc8852426ac5c1887a55e9c838c49cb49416641c4dcb2d7724a8776ba3141b8c867ddfaf99c7e0eb6351dd9a30f92789b58f269f90ef0214dd27d7a89a14508a720e00a549ed15874fd0d10632d5038e9ebc81a1bbc46ddf5c227cdc66d8659a66a3ede4b85937bc57b68662f07db152678c3346e18f367483bb9248d4a6980fc976ef5ee7908d249a1d55a0d7971c8b22835ddf8cafb84051a8fe797065cba08b7464b1001efbc7bffe8f77eba1834c60dc804e0c19c78393427fcb87507924cffc0f136a72eb4be81fc1360f1f89bae412f44869ae695ad45ff2cdbb1016fc0823184ebd71b9ddd1377491ce8d18b5359be6640b1d5307675f467d90d89e7013f31318dea85f87063586c645a6f95b07371fe76c18e79461849dcc29a447b555120635a54465567b8b2e47cf5dab2a8f4679141dd43b7905c95953d0d6153288d810a34329c33cfe8f89048db7575d5c637bac66372eaa802f8231de3f60bdffadf115be54f12db4c19d6ae534ed75cf16c34b518409da638cbbd44a704d49f6613d911f53121bb0ad05ab683e928d37b05f854f9120cdca8d0bfa1ae13ed42b8ae33b0b21567c0386b2f7aaf4487e8b4c88a016954f7bfd1f2fe633e5445b11c489c9ca53359804b425c59a97672573801708e3000ed1faacb76133b044d5b6957b390bff3213d389966e058beb0df64dc9e7356683098323c2d71796f79418535b7e2b11bdb3473ac7bdfb2a680bd6621167b50774c54e35c6399a5da4bc650d6761dd62b6d42ef7bc39cd91d8a5c182c653ce40da21e28eaa1cd7dfb87282ed72fce9ac6afd09d64dcca00385a986a7012018a77b231703a351efbf04fe4468dbd8bd9f9c14e94b011048b31679acba918fff5073d51c4e7c5ab68d4aa9578886690e5bc369e3d5f6f46f119948b6dbccf005385457c489eefe4866e8c94d621f0743a6d236ad2fd0f0fc7a16e77bb6f5cdc87f79bcdca9cdbdbd8ad2344d1ec1344015eb8525627b21b451096e27342d6183dd15b6c97a2bf0aac3210e472d23554a306a5c26fefc2fbdc11fca3e372120c171e64ab5b1fcd7813c5762c9ef3cc199db08bd56b4a259e9eebd303c3d1ab7924dcb3526fc44b349e898aba27a5bb8d0f3a3e6e2ebfe8488155f7e5e369d1d10304df2a5c06b1b666eff99b0cd62303ec6d3d49ec5ee59615f669c5a4e2c9f198a79700e37bcdd3cb56b6d60377b3b6b7b32e3f5dec61c20c9c72df5a500bf22dc01942d711107dc0b856f187c7cb06149da926da662f649f7424675f366a8c4559432cf5b57b5545a03338a1cc92ab7cccbfb3f070406cd629f316726fccf96b62f85499f721261438b90bdd1dc52695d53754ab491a20489f5e554fb0e6e4463c81d44f81b6cb0aeed1c3142c90344f6568934c924ee9a85f86ea5f4d9187d53b39da194d81b72379c8d6d777ca2fb0fc77e89c2d674a95d07ba3fd8fd416fb1bbd13b104408ec332eb067fa2fb06597c2d5aaeb5008588d3ab26a0f34eb47a52449b6f77e580cd45e89398243803ff644e6619996bc946fb6dd7f2d8919b585d3557e9c0bfa26fe4508784e5dcebc8375f3a0bf2259cbb988575bd5c699973ab3796774f9e3c44c539eddcf232cc98a043caffa0887300211919131b4ba5b408d120b05d4eca82af758f58de292197d1b35d77f39e5266ef5dcfb8e4a29d05fa8258d211e2e5446e659c21a49b39fab289e18fcd3166dace5aca48c6cd7de6969c28e26f443d5c24db70eacd7ec12132a469449b3466b8e998e81e55edaef458008ed11e360ace5dfc412be433d497b806a7ddf4d049cfab18384e82d02fc6cdd5d111ed38a8a22b76a6f48f026e8363c0e32cd1699282650362cd2fdd4ec3b2c49f214e9216dd27fb33723c9fcbb49f2f6874bfad6c4e181cbbfa507ef1853cc14bbe97d2f314c896229589cb59015662452ec4ecf2de18079d5f67aaccac79331935718ad730a064225b5f54c1f14ac6e3d2515826c3840476676f45509411133e6b6dbe040fb29e426d0a900c283d5d4a07a293eb1f66d82259cbd9bbce17d42039f4b82061059ad4a78bb4481b4f0eea6a7b4e164e8c30a9c145bd410b40fcfc82e4b495186967c89bd2b6c7991c34b3625a2a1a68fbf23972b4914ac7c3300fc554a97d3768a1b3405483ecd19448ba0031503613022b8041a55e5a3e5b2722f33bfd5f95db5d7c12c236ea219cca6086cf3eb8d35a9e7804e07d1065e86e1a2dae109e2bc805db6d373cc21e77131f193a82583e2c4e2f413c0157e60d472bc6e0eeed965d00fceff1307b050c179ed53a54f2b98e60b32cd41e9663b220e8b6fee4356c052b59ffc15436bfd72f813aeec853db90b3444a905a9717a9db0280e460cd4da8b6db4eb14f56fa79505a33fbc252889e88fb7fc7131eadb41d31d5291c1728da2c2b228ad7f7de9451d04ede1a0efe34f2a3edd8cb4c0a33bed686d4ca111fbb8437fb4e0691c0e2b2c9dbae9202136d70257626ed7dadfe7757f8aeaf147909ea0ce094783bb0000000000000000000000000000000000000000000000060a12171c20", :context :pointer}], :context :pointer}
   :nodes default-bootstrap-nodes})

(def default-petnames
  "Default well-known petnames for devnet authorities and key peers."
  {"axiom" "302a300506032b6570032100b53afd55492fe17fca9d0ef0e07b367bf8333490e43b4ecd3610c12c8e6a79f8"
   "nexus" "302a300506032b65700321009b33a9ebd1866d6db419edabe2de9ee74c884dc86b4214f60e3a26f04cbd9cfc"})

(declare get-status fetch-relay-chain-state! start-browser-auto-sync! start-browser-tab-lock! release-browser-tab-lock! hydrate-browser-kem-member-keys! provision-kem-keys! rotate-kem-keys! browser-artifact-base-url)
(declare start-browser-relay-poll!)
(declare execute-browser-wire-keybox-effects!)
(declare hydrate-browser-live-mldsa65!)
(declare active-browser-key-provider)
(declare handle-peer-rpc-sci-request!)
(declare save-state-to-indexed-db)

(defn browser-hardware-locked?
  "Returns true iff `node` has no unlocked signing capability according to `kp/security-tier`
   (recognizing both raw `:private-key` and non-extractable WebAuthn PRF / WebCrypto providers)."
  [node]
  (if-not (map? node)
    true
    (= :webauthn-locked (kp/security-tier (active-browser-key-provider node)))))

(defn emit-browser-event!
  "Emits a normalized v1.0.0 event to all `BitechoLightNode.onEvent` subscribers.
   If a subscriber callback throws, catches the error, increments the counted
   `:event-listener-errors` diagnostic, emits a `:diagnose` event (`:event-listener-error`),
   and continues delivering to all remaining subscribers (Rules 4 & 5)."
  [node-atom raw-event]
  (let [state (if (deref-safe node-atom) @node-atom {})
        ev-with-meta (cond-> (if (map? raw-event) raw-event {})
                       (nil? (browser/kget raw-event :timestamp-ms :timestampMs))
                       (assoc :timestamp-ms (.now js/Date))
                       (nil? (browser/kget raw-event :event-id :eventId))
                       (assoc :event-id (str "ev-" (:event-seq (swap! browser-runtime-atom update :event-seq inc)))))
        norm-ev (browser-cli/normalize-browser-event state ev-with-meta)
        js-ev (clj->js (browser-cli/event->js-map norm-ev))
        listeners (:event-listeners @browser-runtime-atom)
        listener-errors (volatile! [])]
    (doseq [[_id cb] listeners]
      (try
        (cb js-ev)
        (catch :default err
          (let [err-msg (str (or (when err (.-message err)) err "listener-error"))]
            (vswap! listener-errors conj err-msg)
            (when (deref-safe node-atom)
              (swap! node-atom
                     (fn [curr]
                       (-> curr
                           (update-in [:conn :diagnostics :event-listener-errors] inc0)
                           (assoc-in [:conn :diagnostics :last-error] (str "event-listener-error:" err-msg))))))))))
    (when (and (seq @listener-errors) (not= "diagnose" (:type norm-ev)))
      (doseq [err-msg @listener-errors]
        (emit-browser-event! node-atom
                             {:type "diagnose"
                              :kind :event-listener-error
                              :reason (str "event-listener-error:" err-msg)
                              :timestamp-ms (.now js/Date)})))
    js-ev))

(defn on-event
  "Subscribes `cb` to normalized `BitechoLightNode` v1.0.0 events.
   Returns an `unsubscribeFn` closure."
  [cb]
  (if-not (fn? cb)
    (fn [] nil)
    (let [id (:event-listener-next-id (swap! browser-runtime-atom update :event-listener-next-id inc))]
      (swap! browser-runtime-atom assoc-in [:event-listeners id] cb)
      (fn []
        (swap! browser-runtime-atom update :event-listeners dissoc id)
        nil))))

(defn- emit-diagnose-event!
  "Emits a timestamped `diagnose` event map on `node-atom`."
  ([node-atom diag]
   (emit-diagnose-event! node-atom diag (.now js/Date)))
  ([node-atom diag ts-ms]
   (emit-browser-event! node-atom (assoc diag :type "diagnose" :timestamp-ms ts-ms))))

(defn- notify-ui-listeners! []
  (when-let [na @active-node-atom]
    (let [st (get-status na)]
      (doseq [cb (:ui-listeners @browser-runtime-atom)]
        (try (cb st) (catch :default _ nil))))))

(defn on-state-change
  "Registers a UI listener callback called whenever node connection, session, or chat state updates."
  [cb]
  (when (fn? cb)
    (swap! browser-runtime-atom update :ui-listeners conj cb)
    (when @active-node-atom
      (cb (get-status @active-node-atom)))))

(def redacted-js-key?
  "Canonical forbidden key predicate aliased from bitecho.shell.browser."
  browser/forbidden-persistence-key?)

(defn redact-for-js
  "Recursively redacts private key material and credentials before converting to JS.
   Handles maps, vectors, sets, and sequences at any nesting depth."
  [x]
  (cond
    (map? x)
    (into (empty x)
          (keep (fn [[k v]]
                  (when-not (redacted-js-key? k)
                    [k (redact-for-js v)])))
          x)
    (vector? x) (mapv redact-for-js x)
    (set? x) (into #{} (map redact-for-js x))
    (seq? x) (mapv redact-for-js x)
    :else x))

(declare send-to-all-channels! send-chain-state-query! set-p2p-channel-state dial-browser-p2p-peer! handle-inbound-wire-envelope! route-browser-envelope! poll-relay-envelopes! ack-relay-envelopes! submit-relay-envelope! fetch-relay-chain-state! apply-p2p-liveness-event! stop-browser-auto-sync! browser-synced-epoch browser-read-auth-fetch-opts browser-read-auth-fetch-opts-async browser-read-auth-fetch-async!)

(defn- apply-hardware-identity!
  "Applies a recovered hardware identity map to anchor-state-atom and active-node-atom,
   normalizing to canonical 88-char SPKI :public-hex and 44-byte SPKI :public-key (BIP-010 P-WEB-1),
   and persists the sanitized public state to IndexedDB for refresh continuity (H-5, A-5)."
  [raw-recovered]
  (let [recovered (webauthn/normalize-recovered-identity raw-recovered)]
    (when (and (map? recovered) (:public-hex recovered))
      (when @anchor-state-atom
        (swap! anchor-state-atom
               (fn [st]
                 (cond-> (-> st
                             (assoc-in [:identity :anchor-pubkey] (:public-hex recovered))
                             (assoc-in [:identity :address] (:address recovered))
                             (assoc :anchor-pubkey (:public-hex recovered))
                             (assoc :anchor-address (:address recovered))
                             (assoc :hot-pubkey (:public-hex recovered))
                             (assoc :key-mode :yubikey-discoverable))
                   (:private-key recovered)
                   (assoc :privkey-bytes (:private-key recovered))))))
      (when (and @active-node-atom (:public-key recovered))
        (let [na @active-node-atom
              prev-pub (webauthn/normalize-spki-pubkey-hex (ls-get na :pubkey))
              new-pub (:public-hex recovered)
              pub-changed? (and (some? prev-pub) (not= prev-pub new-pub))
              existing-priv (get-in @na [:keypair :private-key])
              eff-priv (or (:private-key recovered)
                           (when (not pub-changed?) existing-priv))]
          (when eff-priv
            (swap! na
                   (fn [node]
                     (cond-> (-> node
                                 (assoc :keypair {:public-key (:public-key recovered)
                                                  :private-key eff-priv})
                                 (assoc-in [:light-state :pubkey] new-pub)
                                 (update :webauthn merge {:hardware-unlocked? true
                                                          :recovery-source (or (:recovery-source raw-recovered) :yubikey)}))
                       pub-changed?
                       (-> (dissoc :kem-member-keys)
                           (update :light-state dissoc :kem-keys :spend-dacs)
                           (assoc-in [:light-state :chain-state-snapshots] {})
                           (assoc-in [:light-state :account] {:balance 0 :spendable 0 :seq 0 :deps []}))
                       true
                       (assoc :force-boot-catchup? true))))
            ;; If already connected to mesh DataChannels, re-register home-set and query chain state for unlocked identity
            (let [channels (:active-channels @na)
                  open-dcs (keep (fn [[_id dc]] (when (and dc (= (.-readyState dc) "open")) dc)) channels)]
              (when (seq open-dcs)
                (let [reg-res (hub-dispatch/handle-command (ls-of na)
                                                           {"cmd" "register-home-set" "price" 10 "nodes" ["node1" "node2" "node3" "ns1" "ns2" "ns3"]}
                                                           eff-priv)]
                  (swap! na assoc :light-state (:state reg-res))
                  (doseq [env (:net-envelopes reg-res)]
                    (send-to-all-channels! na env)))
                (doseq [dc open-dcs]
                  (send-chain-state-query! na dc))))
            (hydrate-browser-kem-member-keys! na)
            (hydrate-browser-live-mldsa65! na)
            (when (map? (:kem-member-keys @na))
              (let [plan-atom (volatile! nil)]
                (swap! na
                       (fn [curr]
                         (let [p (hub-msg/plan-keybox-boot-hydration (:light-state curr)
                                                                     {:now-ms (.now js/Date)
                                                                      :bypass-rate-limit? true})]
                           (vreset! plan-atom p)
                           (assoc curr :light-state (:state p)))))
                (when (seq (:effects @plan-atom))
                  (execute-browser-wire-keybox-effects! na (:effects @plan-atom)))))
            (persist-na! na))))
      (notify-ui-listeners!)
      recovered)))

(defn apply-restored-state!
  "Applies sanitized persisted state loaded from IndexedDB to node-atom and anchor-state-atom.
   Preserves public identity (pubkey + ech1 address) across browser refresh without generating
   a conflicting random keypair (avoiding Frankenstein state). Private key remains nil until
   unlocked via hardware recovery (H-5, A-5).
   Returns enriched restored state map with top-level :pubkey, :address, and :hardwareLocked."
  [node-atom loaded]
  (when (and node-atom (map? loaded))
    (let [saved-pub (or (get-in loaded [:light-state :pubkey])
                        (:pubkey loaded))]
      (if (ln-shared/non-blank-str? saved-pub)
        (let [saved-addr (bech32m/pubkey->bech32m saved-pub "ech")
              pub-bytes (basalt/hex->bytes saved-pub)
              obs-gen-cid (or (get-in @node-atom [:light-state :bootstrap :network-genesis-cid])
                              (:network-genesis-cid default-bootstrap-descriptor))
              clean-loaded (-> loaded
                               (dissoc :conn :mesh-conns :keypair :x25519 :active-channels)
                               (update :sessions browser/prune-ghost-sessions)
                               (update-in [:light-state :sessions] browser/prune-ghost-sessions)
                               (update :chat-history #(vec (or % [])))
                               (update-in [:light-state :inbox] #(vec (or % [])))
                               (assoc-in [:light-state :bootstrap] default-bootstrap-descriptor)
                               (assoc-in [:light-state :max-epoch-skew]
                                         (or (get-in loaded [:light-state :max-epoch-skew]) 15))
                               (update :light-state
                                       browser/normalize-restored-light-state
                                       #{"bitecho.org/dev" "bitecho.org/team" "bitecho.org/infra"
                                         "devnet.bitecho.org"}
                                       obs-gen-cid))]
          (let [reconciled? (volatile! (boolean (and obs-gen-cid
                                                     (not= (get-in loaded [:light-state :network-genesis-cid])
                                                           (get-in clean-loaded [:light-state :network-genesis-cid])))))]
            (swap! node-atom
                   (fn [curr]
                     (let [curr-kp (:keypair curr)
                           curr-pub (when (and curr-kp (:public-key curr-kp))
                                      (fressian/bytes->hex (:public-key curr-kp)))
                           same-pub? (= curr-pub saved-pub)
                           explicit-sub (:explicit-subnet-id curr)
                           reset-net? (boolean (:reset-network-state? curr))
                           base-light (assoc (browser/preserve-restored-env2-light-state
                                              curr (:light-state clean-loaded))
                                             :pubkey saved-pub
                                             :ephemeral-node? true)
                           rec (hub-dispatch/reconcile-startup-subnet-id
                                base-light explicit-sub nil {:reset-network-state? reset-net?})
                           final-light (:state rec)
                           final-sub (or (:subnet-id final-light) (:subnet-id curr) config/default-network-uri)
                           kept-env2-keys (:explicit-env2-keys curr)]
                       (when (:reconciled? rec)
                         (vreset! reconciled? true))
                       (cond-> (-> curr
                                   (merge clean-loaded)
                                   (assoc :subnet-id final-sub)
                                   (assoc-in [:conn :subnet-id] final-sub)
                                   (assoc :light-state final-light)
                                   (assoc :keypair (if same-pub?
                                                     curr-kp
                                                     {:public-key pub-bytes
                                                      :private-key nil}))
                                   (assoc :x25519 (when same-pub? (:x25519 curr))))
                         (seq kept-env2-keys) (assoc :explicit-env2-keys kept-env2-keys)))))
            (when @reconciled?
              (persist-node-state! @node-atom)))
          (if @anchor-state-atom
            (swap! anchor-state-atom
                   (fn [st]
                     (-> st
                         (assoc-in [:identity :anchor-pubkey] saved-pub)
                         (assoc-in [:identity :address] saved-addr)
                         (assoc :anchor-pubkey saved-pub)
                         (assoc :anchor-address saved-addr)
                         (assoc :hot-pubkey saved-pub)
                         (dissoc :privkey-bytes))))
            (reset! anchor-state-atom
                    (hub-dispatch/init-anchor-state {:pubkey saved-pub} {})))
          (let [cur-node @node-atom
                cur-lock-id (get-in cur-node [:instance-lock :lock-id])
                target-sub (or (get-in cur-node [:light-state :subnet-id]) (:subnet-id cur-node) config/default-network-uri)
                target-pub (or (get-in cur-node [:light-state :pubkey]) saved-pub "anon")
                target-lock-id (str "bitecho-node-" target-sub "-" target-pub)]
            (when (not= cur-lock-id target-lock-id)
              (start-browser-tab-lock! node-atom)))
          (notify-ui-listeners!)
          (let [hw-locked? (nil? (get-in @node-atom [:keypair :private-key]))]
            (-> clean-loaded
                (assoc :pubkey saved-pub
                       :address saved-addr
                       :hardwareLocked hw-locked?))))
        loaded))))

(defn init-anchor
  "Initializes or resets the global Human Anchor state atom."
  ([] (init-anchor nil))
  ([opts]
   (let [opts-map (or (js-opts->map opts) {})
         fallback-kp (or (when-let [na @active-node-atom] (:keypair @na))
                         (crypto/generate-keypair))
         pubkey-hex (or (browser/kget opts-map :pubkey :pubkey-hex) (when-let [na @active-node-atom] (ls-get na :pubkey)) (when fallback-kp (fressian/bytes->hex (:public-key fallback-kp))))
         privkey-bytes (or (browser/kget opts-map :privkey-bytes :cold-privkey) (when fallback-kp (:private-key fallback-kp)))
         st (hub-dispatch/init-anchor-state (assoc opts-map :pubkey pubkey-hex)
                                            (cond-> opts-map
                                              privkey-bytes (assoc :privkey-bytes privkey-bytes)))]
     (reset! anchor-state-atom st)
     (clj->js (redact-for-js (hub-fed/anchor-dashboard-view st))))))

(defn get-anchor-dashboard
  "Returns the Human Anchor dashboard view as a JavaScript object, syncing live balance, burn metrics, and pending offers from active-node-atom."
  []
  (when-not @anchor-state-atom
    (init-anchor nil))
  (when-let [na @active-node-atom]
    (let [node @na
          light-st (:light-state node)
          pub (or (:anchor-pubkey @anchor-state-atom) (:pubkey light-st))
          light-bal (or (get-in light-st [:account :balance]) (:balance light-st))
          light-burned (or (get-in light-st [:local-accounting :burned-ech]) (:burned-ech node))
          pending-offers (or (:pending-offers light-st) {})
          open-sessions (or (:sessions light-st) {})]
      (swap! anchor-state-atom
             (fn [st]
               (let [existing-ids (set (keep #(or (:offer-id %) (:session-id %)) (:pending-offers st)))
                     st1 (cond-> st
                           (and pub (number? light-bal))
                           (assoc-in [:accounts pub :balance] light-bal)
                           (number? light-burned)
                           (assoc-in [:local-accounting :burned-ech] light-burned))]
                 (reduce-kv
                  (fn [acc sid offer]
                    (if (or (contains? existing-ids sid)
                            (contains? open-sessions sid))
                      acc
                      (hub-fed/queue-incoming-offer
                       acc
                       (pending-offer-entry sid offer))))
                  st1
                  pending-offers))))))
  (let [hw-locked? (if-let [na @active-node-atom]
                     (browser-hardware-locked? @na)
                     (nil? (:privkey-bytes @anchor-state-atom)))
        view (-> (hub-fed/anchor-dashboard-view (assoc @anchor-state-atom :hardware-locked? hw-locked?))
                 (assoc :hardware-locked hw-locked?
                        :hardware-locked? hw-locked?
                        :unlocked? (not hw-locked?))
                 (update :identity merge {:hardware-locked hw-locked?
                                          :hardware-locked? hw-locked?
                                          :unlocked? (not hw-locked?)}))]
    (clj->js (redact-for-js view))))

(defn register-yubikey
  "Configures YubiKey discoverable credential options and updates anchor key-mode."
  ([] (register-yubikey nil))
  ([opts]
   (let [opts-map (if (map? opts) opts (when opts (js->clj opts :keywordize-keys true)))
         reg-opts (webauthn/build-registration-options opts-map)]
     (when @anchor-state-atom
       (swap! anchor-state-atom assoc :key-mode :yubikey-discoverable))
     (clj->js (redact-for-js reg-opts)))))

(defn recover-from-yubikey
  "Recovers identity from WebAuthn assertion/userHandle without generating silent random identity.
   Recognizes both top-level {:public-hex ...} and nested {:identity {:public-hex ...}} redacted shapes,
   normalizes to canonical 88-char SPKI :public-hex, and never overwrites an already-unlocked
   active-node-atom :private-key with nil (BIP-010 P-WEB-1).
   Fails closed with {:ok false :error 'recovery-failed'} if recovery input is missing or invalid."
  [seed-or-opts]
  (let [raw-bytes? (or (instance? js/Uint8Array seed-or-opts)
                       (and (exists? js/ArrayBuffer)
                            (or (instance? js/ArrayBuffer seed-or-opts)
                                (.isView js/ArrayBuffer seed-or-opts))))
        opts-map (cond
                   raw-bytes? {:user-handle seed-or-opts}
                   (map? seed-or-opts) seed-or-opts
                   (some? seed-or-opts) (js->clj seed-or-opts :keywordize-keys true)
                   :else nil)
        existing-ident (or (when (map? opts-map)
                             (when (map? (:identity opts-map)) (:identity opts-map)))
                           (when (and (map? opts-map) (:public-hex opts-map)) opts-map))
        prf-out (or (when (and (some? seed-or-opts) (= "object" (js* "typeof ~{}" seed-or-opts)) (not (map? seed-or-opts)))
                      (or (gobj/get seed-or-opts "prfOutput")
                          (gobj/get seed-or-opts "prf_output")
                          (gobj/get seed-or-opts "prf-output")
                          (when-let [cer (or (gobj/get seed-or-opts "clientExtensionResults")
                                             (gobj/get seed-or-opts "client_extension_results")
                                             (gobj/get seed-or-opts "extensions")
                                             (when-let [f (gobj/get seed-or-opts "getClientExtensionResults")]
                                               (when (fn? f) (.call f seed-or-opts))))]
                            (when-let [prf (or (gobj/get cer "prf") cer)]
                              (or (gobj/get prf "first")
                                  (when-let [r (gobj/get prf "results")]
                                    (gobj/get r "first")))))
                          (when-let [prf (gobj/get seed-or-opts "prf")]
                            (or (gobj/get prf "first")
                                (when-let [r (gobj/get prf "results")]
                                  (gobj/get r "first"))))
                          (when-let [r (gobj/get seed-or-opts "results")]
                            (gobj/get r "first"))))
                    (when (map? opts-map)
                      (or (browser/kget opts-map :prf-output :prfOutput :prf_output) (get-in opts-map [:results :first]) (get-in opts-map [:prf :results :first]) (get-in opts-map [:extensions :prf :results :first]) (get-in opts-map [:clientExtensionResults :prf :results :first]) (get-in opts-map [:client-extension-results :prf :results :first]))))
        user-handle (or (when raw-bytes? seed-or-opts)
                        (when (and (some? seed-or-opts) (= "object" (js* "typeof ~{}" seed-or-opts)) (not (map? seed-or-opts)))
                          (or (gobj/get seed-or-opts "userHandle")
                              (gobj/get seed-or-opts "user_handle")
                              (when-let [r (gobj/get seed-or-opts "response")]
                                (or (gobj/get r "userHandle")
                                    (gobj/get r "user_handle")))))
                        (when existing-ident (browser/kget existing-ident :user-handle :seed))
                        (when (map? opts-map)
                          (or (browser/kget opts-map :user-handle :userHandle :user_handle) (get-in opts-map [:response :userHandle]) (get-in opts-map [:response :user-handle]) (get-in opts-map [:response :user_handle]) (browser/kget opts-map :seed-bytes :seedBytes :seed_bytes)))
                        (when (string? seed-or-opts) seed-or-opts)
                        (when (sequential? seed-or-opts) seed-or-opts))
        stage1-diag (when (map? opts-map) (:diagnostics opts-map))
        stage1-failed? (and (map? opts-map) (false? (:ok opts-map)))
        input-shape (cond
                      (nil? seed-or-opts) "nil"
                      stage1-failed? "stage1-failed-result"
                      raw-bytes? "raw-bytes"
                      (some? user-handle) "assertion-or-user-handle"
                      (some? prf-out) "prf-output"
                      (and existing-ident (:public-hex existing-ident)) "redacted-identity-double-recovery"
                      (map? opts-map) (str "map-keys:" (str/join "," (sort (map name (keys opts-map)))))
                      :else "other")
        raw-recovered (cond
                        stage1-failed? nil

                        (some? user-handle)
                        (webauthn/recover-seed-from-assertion
                         (if (map? opts-map)
                           (assoc opts-map :user-handle user-handle)
                           {:user-handle user-handle}))

                        (some? prf-out)
                        (webauthn/derive-identity-from-prf prf-out)

                        (and existing-ident (:public-hex existing-ident))
                        existing-ident

                        :else nil)
        recovered (when raw-recovered
                    (webauthn/normalize-recovered-identity raw-recovered))
        rec-pk (when (map? recovered) (:public-hex recovered))
        rec-pk-len (if (string? rec-pk) (count rec-pk) 0)
        rec-pk-fmt (cond (= rec-pk-len 88) "88-char-spki-hex"
                         (= rec-pk-len 64) "64-char-raw-hex"
                         :else "none")
        merged-diag (merge (or stage1-diag (webauthn/inspect-assertion-diagnostics seed-or-opts))
                           {:second-call-ran true
                            :second-call-input-shape input-shape
                            :recovered-key-length rec-pk-len
                            :recovered-key-format rec-pk-fmt})]
    (if-not recovered
      (let [fail-stage (or (when stage1-failed? (:failure-stage opts-map))
                           (if raw-recovered "normalize-recovered-identity" "recover-from-yubikey"))
            fail-reason (or (when stage1-failed? (:failure-reason opts-map))
                            (cond
                              (nil? seed-or-opts) "nil-input-to-recover-from-yubikey"
                              (and (nil? user-handle) (nil? prf-out) (nil? existing-ident))
                              (str "no-user-handle-prf-or-public-hex-in-input (" input-shape ")")
                              (nil? raw-recovered) (str "seed-derivation-returned-nil (" input-shape ")")
                              :else (str "normalize-recovered-identity-returned-nil (raw-public-hex-len="
                                         (count (str (:public-hex raw-recovered))) ")")))]
        (clj->js {:ok false
                  :error "recovery-failed"
                  :failure-stage fail-stage
                  :failure-reason fail-reason
                  :diagnostics (assoc merged-diag
                                      :failure-stage fail-stage
                                      :failure-reason fail-reason)}))
      (let [applied (or (apply-hardware-identity! recovered) recovered)]
        (clj->js (assoc (redact-for-js applied)
                        :ok true
                        :diagnostics merged-diag))))))

(defn generate-non-extractable-key
  "Generates and returns non-extractable WebCrypto key spec and metadata."
  ([] (generate-non-extractable-key nil))
  ([opts]
   (let [opts-map (if (map? opts) opts (when opts (js->clj opts :keywordize-keys true)))
         spec (webauthn/generate-non-extractable-keypair-spec opts-map)]
     (when @anchor-state-atom
       (swap! anchor-state-atom assoc :key-mode :webcrypto-non-extractable))
     (clj->js spec))))

(declare accept-channel-offer)

(defn- current-anchor-state []
  (or @anchor-state-atom (hub-dispatch/init-anchor-state)))

(defn- commit-anchor-res!
  [new-state extra]
  (reset! anchor-state-atom new-state)
  (clj->js (assoc extra :ok true :dashboard (redact-for-js (hub-fed/anchor-dashboard-view new-state)))))

(defn approve-offer-cmd
  "Approves a pending offer in the Human Anchor queue and accepts any matching live channel offer."
  [offer-id & [opts]]
  (let [id (str offer-id)
        opts-map (when opts (js->clj opts :keywordize-keys true))
        na @active-node-atom
        live-offer? (and na (some? (ls-get na :pending-offers id)))]
    (if (and live-offer? (nil? (get-in @na [:keypair :private-key])))
      (clj->js {:ok false
                :error "hardware-unlock-required"
                :dashboard (redact-for-js (hub-fed/anchor-dashboard-view (current-anchor-state)))})
      (let [[new-state effects] (hub-fed/approve-offer (current-anchor-state) id opts-map)]
        (when live-offer?
          (accept-channel-offer na id))
        (commit-anchor-res! new-state {:effects effects})))))

(defn deny-offer-cmd
  "Denies a pending offer in the Human Anchor queue with an explicit reason."
  [offer-id & [reason]]
  (let [id (str offer-id)
        [new-state effects] (hub-fed/deny-offer (current-anchor-state) id (or reason "denied-by-human-anchor"))]
    (when-let [na @active-node-atom]
      (swap! na update-in [:light-state :pending-offers] dissoc id))
    (commit-anchor-res! new-state {:effects effects})))

(defn supervise-agent-cmd
  "Registers an autonomous agent under human anchor supervision with an issued DAC."
  [agent-id hot-pubkey & [perms]]
  (let [aid (str agent-id)
        new-state (hub-fed/register-supervised-agent (current-anchor-state)
                                                     {:agent-id aid
                                                      :hot-pubkey (str hot-pubkey)
                                                      :permissions (when perms (js->clj perms :keywordize-keys true))})]
    (commit-anchor-res! new-state {:agentId aid})))

(defn revoke-agent-dac-cmd
  "Emergency revocation of a supervised agent's DAC."
  [agent-id & [reason]]
  (let [[new-state effects] (hub-fed/revoke-agent-dac (current-anchor-state) (str agent-id)
                                                      (or reason "emergency-human-anchor-revocation"))]
    (commit-anchor-res! new-state {:effects effects})))

(defn encode-bech32m-cmd
  "Encodes raw bytes or hex into a Bech32m address."
  [bytes-or-hex & [hrp]]
  (bech32m/pubkey->bech32m bytes-or-hex (or hrp "ech")))

(defn decode-bech32m-cmd
  "Decodes a Bech32m address into a JavaScript object."
  [bech-str]
  (clj->js (bech32m/decode-address bech-str)))

(defn run-anchor-end-to-end-demo
  "Executes a complete self-contained Human Anchor lifecycle demo and returns results."
  [& _args]
  (let [seed (crypto/random-bytes 32)
        recovered (webauthn/recover-seed-from-assertion {:user-handle seed})
        anchor-pub (:public-hex recovered)
        anchor-addr (:address recovered)
        st0 (hub-dispatch/init-anchor-state {:pubkey anchor-pub}
                                            {:privkey-bytes (:private-key recovered)
                                             :key-mode :yubikey-discoverable})
        st1 (hub-fed/set-service-offer st0 :ai-inference {:price 100 :burn-floor 100})
        st2 (hub-fed/queue-incoming-offer st1 {:offer-id "off-demo-1" :peer-id "worker-node-1" :burn 100})
        [st3 _app-effects] (hub-fed/approve-offer st2 "off-demo-1")
        hot-kp (crypto/generate-keypair)
        hot-pub (fressian/bytes->hex (:public-key hot-kp))
        st4 (hub-fed/register-supervised-agent st3 {:agent-id "sub-agent-alpha"
                                                    :hot-pubkey hot-pub
                                                    :max-spend 5000})
        st5 (hub-fed/log-agent-activity st4 "sub-agent-alpha" {:type :offer-accepted :offer-id "off-demo-1"})
        [st6 _rev-effects] (hub-fed/revoke-agent-dac st5 "sub-agent-alpha" "routine-rotation")
        st7 (hub-fed/create-team-call-subnet st6 {:topic-name "core-devs" :peers ["worker-node-1"]})
        dashboard (redact-for-js (hub-fed/anchor-dashboard-view st7))]
    (reset! anchor-state-atom st7)
    (clj->js {:ok true
              :anchorAddress anchor-addr
              :anchorPubkey anchor-pub
              :keyMode :yubikey-discoverable
              :fidoSecurity (get-in dashboard [:fido-authenticator])
              :offersApproved (:offers-approved st7)
              :supervisedAgentsCount (count (:supervised-agents st7))
              :supervisedAgentRevoked (= :revoked (get-in st7 [:supervised-agents "sub-agent-alpha" :status]))
              :teamCallSubnet (get-in dashboard [:team-call-subnet :subnet-id])
              :dashboard dashboard})))

(defn init-node
  "Initializes a new browser light-node state atom and records it in active-node-atom."
  ([] (init-node nil))
  ([opts]
   (let [opts-map (js-opts->map opts)
         node-id (or (browser/kget opts-map :peer-id :peerId) (str "browser-" (fressian/bytes->hex (crypto/random-bytes 4))))
         explicit-subnet-id (browser/kget opts-map :explicit-subnet-id :explicitSubnetId)
         default-subnet-id (or (browser/kget opts-map :default-subnet-id :defaultSubnetId :subnet-id :subnetId) config/default-network-uri)
         raw-subnet-id (or explicit-subnet-id default-subnet-id)
         reset-network-state? (boolean (browser/kget opts-map :reset-network-state? :resetNetworkState))
         relay-url (or (browser/kget opts-map :relay-url :relayUrl) (when (and (exists? js/window) (exists? js/URLSearchParams) (some? (.-location js/window)))
                                                                      (try
                                                                        (let [params (js/URLSearchParams. (.-search (.-location js/window)))]
                                                                          (or (.get params "relay-url") (.get params "relayUrl")))
                                                                        (catch :default _ nil))))
         sync-interval-ms (browser/kget opts-map :sync-interval-ms :syncIntervalMs)
         stall-threshold-ms (browser/kget opts-map :stall-threshold-ms :stallThresholdMs)
         custom-bootstrap (let [b (:bootstrap opts-map)
                                vals-opt (:validators opts-map)]
                            (cond
                              (map? b) (if vals-opt (assoc b :validators vals-opt) b)
                              (some? vals-opt) (assoc default-bootstrap-descriptor :validators vals-opt)
                              :else default-bootstrap-descriptor))
         active-net (or (config/resolve-network-uri opts-map)
                        (config/resolve-network-uri custom-bootstrap)
                        config/default-network-uri)
         keypair (crypto/generate-keypair)
         x25519 (sealed/generate-x25519-keypair)
         pubkey-hex (fressian/bytes->hex (:public-key keypair))
         subscribe-subnets (browser/kget opts-map :subscribe-subnets :subscribeSubnets :subscribed-subnets :subscribedSubnets)
         require-pqc? (boolean (browser/kget opts-map :require-pqc? :requirePqc))
         require-pqc-id? (boolean (browser/kget opts-map :require-pqc-identity? :requirePqcIdentity))
         principal-id (browser/kget opts-map :principal-id :principalId)
         sig-alg (browser/kget opts-map :sig-alg :sigAlg)
         trusted-auths (browser/kget opts-map :trusted-authority-pubkeys :trustedAuthorityPubkeys)
         init-light (hub-pers/init-light-state {:pubkey-hex pubkey-hex}
                                               (cond-> {:subnet-id raw-subnet-id
                                                        :network-uri active-net
                                                        :bootstrap custom-bootstrap
                                                        :economy-enabled? true
                                                        :burn-floor 100
                                                        :autonomous? false}
                                                 (some? subscribe-subnets) (assoc :subscribe-subnets subscribe-subnets)
                                                 require-pqc? (assoc :require-pqc? true)
                                                 require-pqc-id? (assoc :require-pqc-identity? true)
                                                 principal-id (assoc :principal-id principal-id)
                                                 sig-alg (assoc :sig-alg sig-alg)))
         subnet-id (:subnet-id init-light)
         tr-boot (verify-browser-boot-trusted-root opts-map)
         _ (when-not (:ok? tr-boot)
             (let [err-k (or (:error tr-boot) :trusted-root-manifest-unavailable)]
               (swap! browser-runtime-atom
                      (fn [rt]
                        (-> rt
                            (assoc-in [:updater :last-error] err-k)
                            (update-in [:updater :diagnostics :dropped] inc0)
                            (update-in [:updater :diagnostics :causes err-k] inc0))))
               (throw (ex-info (str "Trusted-root boot verification failed: " (name err-k))
                               {:error err-k :effects (:effects tr-boot)}))))
         light-st (cond-> (assoc init-light
                                 :trusted-root {:digest (:digest tr-boot)
                                                :release-generation (:release-generation tr-boot)
                                                :app-release-cid (:app-release-cid tr-boot)}
                                 :petnames default-petnames
                                 :petname-meta {}
                                 :ephemeral-node? true
                                 :max-epoch-skew 15)
                    relay-url (assoc :relay-url relay-url)
                    (coll? trusted-auths) (assoc :trusted-authority-pubkeys (vec trusted-auths)))
         conn-state (browser/initial-conn-state {:peer-id node-id :subnet-id subnet-id})
         mesh-conns (browser/initial-mesh-conns-state)
         node-atom (atom (browser/apply-browser-env2-opts
                          (cond-> {:peer-id node-id
                                   :subnet-id subnet-id
                                   :explicit-subnet-id explicit-subnet-id
                                   :default-subnet-id default-subnet-id
                                   :reset-network-state? reset-network-state?
                                   :relay-url relay-url
                                   :sync-interval-ms sync-interval-ms
                                   :stall-threshold-ms stall-threshold-ms
                                   :keypair keypair
                                   :x25519 x25519
                                   :conn conn-state
                                   :mesh-conns mesh-conns
                                   :shell-lifecycle (rt-adapter/init-shell-lifecycle {:peer-id node-id})
                                   :auto-sync (sync-core/init-sync-state
                                               (cond-> {:generation 1}
                                                 sync-interval-ms (assoc :interval-ms sync-interval-ms)
                                                 stall-threshold-ms (assoc :stall-threshold-ms stall-threshold-ms)))
                                   :instance-lock (lock-core/init-lock-state
                                                   {:mode :web-lock
                                                    :lock-id (str "bitecho-node-"
                                                                  (or (:subnet-id light-st) (:subnet-id opts-map) config/default-network-uri)
                                                                  "-"
                                                                  (or (:pubkey light-st) "anon"))
                                                    :self-id (str "tab-" (.now js/Date))
                                                    :runtime "browser"
                                                    :generation 1})
                                   :light-state light-st
                                   :petnames default-petnames
                                   :petname-meta {}
                                   :chat-history []
                                   :active-channels {}
                                   :p2p-channels {}
                                   :state-root
                                   (reduce (fn [r spec]
                                             (first (state-root/register-resource-registry r spec)))
                                           (state-root/register-persistence-sanitizer
                                            (state-root/init-state-root {:node-id (or (:pubkey light-st) "browser") :runtime :browser})
                                            browser/sanitize-state-for-persistence)
                                           [{:registry/name :shell/p2p-channels
                                             :registry/bound {:max-entries state-root/default-max-p2p-peers :max-bytes nil :eviction :oldest}
                                             :registry/reaper {:on-close true :on-overwrite true}
                                             :registry/destroy! (fn [entry]
                                                                  (browser/close-p2p-channel-and-transport! entry))}
                                            {:registry/name :shell/active-channels
                                             :registry/bound {:max-entries 32 :max-bytes nil :eviction :reconnect-reset}
                                             :registry/reaper {:on-reconnect true}
                                             :registry/destroy! (fn [^js ch]
                                                                  (when ch (try (.close ch) (catch :default _ nil))))}])
                                   :sessions {}
                                   :inbox []
                                   :outbox []
                                   :burned-ech 0
                                   :autonomous? false}
                            require-pqc? (assoc :require-pqc? true)
                            require-pqc-id? (assoc :require-pqc-identity? true)
                            (coll? trusted-auths) (assoc :trusted-authority-pubkeys (vec trusted-auths)))
                          opts-map))]
     (reset! active-node-atom node-atom)
     (when (some? (get-in @node-atom [:keypair :private-key]))
       (hydrate-browser-live-mldsa65! node-atom))
     ;; BIP-025 (V-RT5): Trigger v1->v2 IDB blob migration before any persist-state overwrite can occur.
     (when-not (false? (:restore-persisted? opts-map))
       (try
         (browser/load-persisted-state
          (fn [err _loaded]
            (when err
              (browser/record-browser-cache-diagnostic! :browser-cache-persist-failed (str err)))))
         (catch :default e
           (browser/record-browser-cache-diagnostic! :browser-cache-persist-failed (str e)))))
     (start-browser-tab-lock! node-atom)
     (let [defer-conn? (boolean (browser/kget opts-map :defer-connect? :deferConnect))]
       (when (and (not defer-conn?) (not (false? (:auto-sync? opts-map))))
         (start-browser-auto-sync! node-atom))
       (when (:persist? opts-map)
         (save-state-to-indexed-db node-atom))
       (when (and (not defer-conn?)
                  (not (false? (:relay-poll? opts-map))))
         (start-browser-relay-poll! node-atom)))
     (notify-ui-listeners!)
     node-atom)))

(defn start-browser-relay-poll!
  "Idempotently starts HTTP relay chain-state fetch and 1s gated `/relay/v1/poll` loop
   (honoring `browser/should-poll-http-relay?` so WebRTC open suppresses redundant HTTP polls).
   Called from `init-node` when not deferred and from `connect-mesh` on connect/reconnect."
  [node-atom]
  (when (and node-atom @node-atom (nil? (:relay-poll-timer @node-atom)) (exists? js/fetch))
    (let [relay-url (:relay-url @node-atom)
          relay-urls (browser/select-browser-relay-urls relay-url)]
      (when relay-url
        (fetch-relay-chain-state! relay-url {:node-atom node-atom}))
      (let [saved-mseq (or (get-in @node-atom [:light-state :relay-since-seq])
                           (some-> (safe-local-storage-get "relay-since-seq") js/parseInt)
                           0)
            saved-bseq (or (get-in @node-atom [:light-state :relay-since-broadcast-seq])
                           (some-> (safe-local-storage-get "relay-since-broadcast-seq") js/parseInt)
                           0)
            poll-atom (let [init-poll {:active-relay-idx 0
                                       :since-mseq (long (if (and saved-mseq (not (js/isNaN saved-mseq))) saved-mseq 0))
                                       :since-bseq (long (if (and saved-bseq (not (js/isNaN saved-bseq))) saved-bseq 0))
                                       :polling? false
                                       :poll-gate nil}]
                        (server-shared/init-atom-cursor! node-atom [:relay-poll] init-poll))
            current-relay-url (fn [] (nth relay-urls (mod (:active-relay-idx @poll-atom) (count relay-urls))))
            record-poll-failure!
            (fn [r-url err-msg]
              (swap! poll-atom update :active-relay-idx inc)
              (when (deref-safe node-atom)
                (swap! node-atom
                       (fn [curr]
                         (-> curr
                             (update-in [:light-state :diagnostics :broadcast-poll-failed] inc0)
                             (assoc-in [:light-state :diagnostics :last-error] (str "broadcast-poll-failed:" err-msg)))))
                (emit-diagnose-event! node-atom
                                      {:kind :broadcast-poll-failed
                                       :reason :broadcast-poll-failed
                                       :relay-url r-url
                                       :error (str err-msg)})))
            poll-tick!
            (fn poll-tick! []
              (when-let [cur-node @node-atom]
                (let [mesh-diag (browser/summarize-mesh-diagnostics (:mesh-conns cur-node))
                      gate-input (when-not (:force-boot-catchup? cur-node) (:poll-gate @poll-atom))
                      gate-res (browser/should-poll-http-relay?
                                gate-input
                                {:conn-phase (get-in cur-node [:conn :phase])
                                 :open-mesh-peers (count (:open-peers mesh-diag))
                                 :instance-role (get-in cur-node [:instance-lock :role])})]
                     ;; Commit poll-gate whenever no poll is needed (e.g. WebRTC recovery updates
                     ;; :last-webrtc-open?) OR privkey is unlocked; only withhold when poll needed & locked.
                  (let [cur-priv (get-in cur-node [:keypair :private-key])]
                    (when (or (not (:poll? gate-res)) (some? cur-priv))
                      (swap! poll-atom assoc :poll-gate (:next-state gate-res))
                      (when (:force-boot-catchup? cur-node)
                        (swap! node-atom dissoc :force-boot-catchup?))))
                  (when-let [diag (:diagnose gate-res)]
                    (inc-ls-diag! node-atom :webrtc-to-http-fallback)
                    (emit-diagnose-event! node-atom (assoc diag :kind :webrtc-to-http-fallback)))
                  (when (:poll? gate-res)
                    (let [prev-box (volatile! nil)
                          _ (swap! node-atom (fn [st]
                                               (let [p (:relay-poll st)]
                                                 (vreset! prev-box p)
                                                 (assoc-in st [:relay-poll :polling?] true))))
                          prev @prev-box]
                      (when-not (:polling? prev)
                        (let [st (:light-state cur-node)
                              pk-hex (or (:pubkey st)
                                         (when-let [pb (get-in cur-node [:keypair :public-key])]
                                           (fressian/bytes->hex pb)))
                              privkey (:private-key (:keypair cur-node))
                              r-url (current-relay-url)]
                          (if-not privkey
                            (swap! poll-atom assoc :polling? false)
                            (-> (poll-relay-envelopes!
                                 r-url pk-hex privkey
                                 (cond-> {:since-seq (:since-mseq @poll-atom)
                                          :since-broadcast-seq (:since-bseq @poll-atom)
                                          :subnets (vec (sort (hub-dispatch/effective-subscribed-subnets st)))
                                          :timeout-ms 2000
                                          :node-atom node-atom}
                                   (browser-synced-epoch node-atom) (assoc :poll-epoch (browser-synced-epoch node-atom))))
                                (.then (fn [poll-res]
                                         (try
                                           (if (false? (:ok poll-res))
                                             (record-poll-failure! r-url (or (:error poll-res) "relay-poll-failed"))
                                             (let [msgs (or (:messages poll-res) [])
                                                   bcasts (or (:broadcasts poll-res) [])
                                                   all-items (concat msgs bcasts)
                                                   new-mseq (when (seq msgs)
                                                              (let [last-m (last msgs)]
                                                                (some-> (browser/kget last-m :relay_seq :relay-seq) long)))
                                                   new-bseq (when (seq bcasts)
                                                              (let [last-b (last bcasts)]
                                                                (some-> (browser/kget last-b :broadcast_seq :broadcast-seq) long)))
                                                   cur-poll (swap! poll-atom
                                                                   (fn [p]
                                                                     (cond-> p
                                                                       new-mseq (assoc :since-mseq new-mseq)
                                                                       new-bseq (assoc :since-bseq new-bseq))))
                                                   mseq-val (:since-mseq cur-poll)
                                                   bseq-val (:since-bseq cur-poll)]
                                               (swap! node-atom (fn [n]
                                                                  (-> n
                                                                      (assoc-in [:light-state :relay-since-seq] mseq-val)
                                                                      (assoc-in [:light-state :relay-since-broadcast-seq] bseq-val))))
                                               (when (or (seq msgs) (seq bcasts))
                                                 (persist-node-state! @node-atom)
                                                 (safe-local-storage-set! "relay-since-seq" (str mseq-val))
                                                 (safe-local-storage-set! "relay-since-broadcast-seq" (str bseq-val)))
                                               (doseq [item all-items]
                                                 (let [env-raw (browser/kget item :envelope_hex :envelope)
                                                       wire-bytes (when env-raw
                                                                    (try (basalt/hex->bytes (str env-raw)) (catch :default _ nil)))]
                                                   (when wire-bytes
                                                     (handle-inbound-wire-envelope! node-atom wire-bytes))))
                                               (when (or (seq msgs) (seq bcasts))
                                                 (ack-relay-envelopes!
                                                  r-url pk-hex privkey mseq-val
                                                  (cond-> {:ack-broadcast-seq bseq-val :node-atom node-atom}
                                                    (browser-synced-epoch node-atom) (assoc :poll-epoch (browser-synced-epoch node-atom)))))))
                                           (finally
                                             (swap! poll-atom assoc :polling? false)))))
                                (.catch (fn [err]
                                          (record-poll-failure! r-url (or (when err (.-message err)) err "poll-exception"))
                                          (swap! poll-atom assoc :polling? false))))))))))))]
        (poll-tick!)
        (let [t (js/setInterval poll-tick! 1000)]
          (when (and t (fn? (aget t "unref")))
            (.call (aget t "unref") t))
          (swap! node-atom assoc :relay-poll-timer t))))))

(defn- kw-or-str->name
  [v default-str]
  (if (or (keyword? v) (symbol? v) (string? v))
    (name v)
    default-str))

(defn- format-recent-events-js
  [events]
  (mapv (fn [e]
          (cond-> {:seq (:seq e)
                   :peerId (:peer-id e)
                   :kind (kw-or-str->name (:kind e) "unknown")
                   :generation (long (or (:generation e) 0))
                   :phase (kw-or-str->name (:phase e) "idle")
                   :reason (:reason e)}
            (:ice-state e) (assoc :iceState (:ice-state e))
            (:connection-state e) (assoc :connectionState (:connection-state e))
            (:event-gen e) (assoc :eventGen (:event-gen e))
            (:timestamp-ms e) (assoc :timestampMs (:timestamp-ms e))))
        (or events [])))

(defn- format-peer-diagnostics-js
  [peer-map]
  (into {}
        (map (fn [[pid p]]
               [pid {:peerId pid
                     :phase (kw-or-str->name (:phase p) "idle")
                     :generation (long (or (:generation p) 0))
                     :lastError (:last-error p)
                     :dropped (long (or (:dropped p) 0))
                     :ignoredStale (long (or (:ignored-stale p) 0))
                     :unsupportedFormatDropped (long (or (:unsupported-format-dropped p) 0))
                     :backgroundThrottledEvents (long (or (:background-throttled-events p) 0))
                     :iceDisconnects (long (or (:ice-disconnects p) 0))
                     :iceReconnects (long (or (:ice-reconnects p) 0))
                     :closeCount (long (or (:close-count p) 0))
                     :dialFailures (long (or (:dial-failures p) 0))
                     :lastIceState (:last-ice-state p)
                     :lastConnectionState (:last-connection-state p)
                     :recentEvents (format-recent-events-js (:recent-events p))}]))
        (or peer-map {})))

(defn- browser-webcrypto-available?
  "Closure :advanced-safe feature detection for WebCrypto SubtleCrypto + IndexedDB."
  []
  (let [gt js/globalThis
        crypto-obj (when gt (gobj/get gt "crypto"))
        subtle-obj (when crypto-obj (gobj/get crypto-obj "subtle"))
        idb-obj (when gt (gobj/get gt "indexedDB"))]
    (boolean (and subtle-obj idb-obj))))

(defn- browser-webauthn-available?
  "Closure :advanced-safe feature detection for navigator.credentials + PublicKeyCredential."
  []
  (let [gt js/globalThis
        nav (when gt (gobj/get gt "navigator"))
        creds (when nav (gobj/get nav "credentials"))
        pkc (when gt (gobj/get gt "PublicKeyCredential"))]
    (boolean (and creds pkc))))

(defn- detect-browser-keystore-tier
  "Determines accurate, truthful Row 11 Phase 1 `keystore_security_tier` for Browser runtime (F6):
   - Only reports `:webauthn-prf-non-extractable` when an enrolled WebAuthn PRF credential is actively backing the key.
   - Only reports `:webcrypto-non-extractable` when a non-extractable WebCrypto CryptoKey is actively backing the key.
   - Reports `:webauthn-locked` ONLY when private key material is absent AND WebAuthn is actually enrolled.
   - Reports `:ephemeral-readonly-orphaned` when private key material is absent with no WebAuthn credential.
   - Reports `:ephemeral-memory` when an in-memory keypair is active."
  [node]
  (browser/classify-browser-keystore-tier
   node
   {:webauthn-available? (browser-webauthn-available?)
    :webcrypto-available? (browser-webcrypto-available?)}))

(defn- make-browser-webcrypto-key-provider
  "Constructs a Closure `:advanced`-safe non-extractable WebCrypto / WebAuthn PRF `IKeyProvider` +
   `IAsyncKeyProvider` (F6b). Never extracts raw private-key bytes; `sign-async` delegates directly
   to `crypto.subtle.sign(\"Ed25519\", cryptoPrivKey, msg)` via `gobj/get`."
  [pub-bytes crypto-priv-key domain-secret tier]
  (let [pub-u8 (if (instance? js/Uint8Array pub-bytes) pub-bytes (js/Uint8Array. pub-bytes))
        pub-hex (str/lower-case (fressian/bytes->hex pub-u8))
        eff-tier (if (contains? kp/security-tiers tier) tier :webcrypto-non-extractable)]
    (reify
      kp/IKeyProvider
      (public-key [_] pub-hex)
      (public-key-bytes [_] pub-u8)
      (sign [_ _message-bytes]
        {:ok? false
         :error :async-sign-required
         :hint "Non-extractable WebCrypto key requires kp/sign-async"})
      (x25519-agree [_ _peer-x25519-pubkey-bytes]
        {:ok? false
         :error :x25519-unavailable-on-ed25519-webcrypto})
      (derive-domain-key [_ domain-context]
        (if (and (some? domain-secret) (fressian/bytes? domain-secret))
          (sealed/hkdf-sha256 (fressian/utf8->bytes "bitecho-webcrypto-provider-v1")
                              domain-secret
                              (fressian/utf8->bytes (str (or domain-context "default")))
                              32)
          {:ok? false :error :hardware-unlock-required}))
      (security-tier [_] eff-tier)
      kp/IAsyncKeyProvider
      (sign-async [_ message-bytes]
        (let [subtle (global-crypto-subtle)
              sign-fn (when subtle (gobj/get subtle "sign"))
              msg-u8 (if (instance? js/Uint8Array message-bytes)
                       message-bytes
                       (if (string? message-bytes)
                         (fressian/utf8->bytes message-bytes)
                         (js/Uint8Array. message-bytes)))]
          (if-not (and (fn? sign-fn) (some? crypto-priv-key))
            (js/Promise.resolve {:ok? false :error :webcrypto-sign-unavailable})
            (-> (.call sign-fn subtle "Ed25519" crypto-priv-key msg-u8)
                (.then (fn [ab] (js/Uint8Array. ab)))
                (.catch (fn [e]
                          {:ok? false
                           :error :webcrypto-sign-failed
                           :detail (err-msg e)})))))))))

(defn- make-webauthn-prf-key-provider
  "Constructs a `:webauthn-prf-non-extractable` `IKeyProvider` + `IAsyncKeyProvider` ONLY when an
   enrolled WebAuthn PRF credential (`credential-id`) and active PRF secret / non-extractable
   WebCrypto `CryptoKey` are genuinely present (F6 + F6b)."
  [credential-id pub-bytes crypto-priv-key prf-secret]
  (when (and (some? credential-id)
             (some? crypto-priv-key)
             (some? prf-secret))
    (make-browser-webcrypto-key-provider pub-bytes crypto-priv-key prf-secret :webauthn-prf-non-extractable)))

(defn normalize-ed25519-spki-hex
  "Normalizes an Ed25519 public key hex string to canonical lowercase 88-hex SPKI DER format.
   Raw 32-byte (64-hex) WebCrypto public keys are wrapped with `principal/ed25519-spki-prefix-hex`
   so they compare identically against light-node SPKI `:pubkey`."
  [pk]
  (when (ln-shared/non-blank-str? pk)
    (let [s (str/lower-case (str/trim pk))]
      (cond
        (and (= 64 (count s)) (re-matches #"[0-9a-f]{64}" s))
        (str principal/ed25519-spki-prefix-hex s)

        (and (= 88 (count s)) (str/starts-with? s principal/ed25519-spki-prefix-hex)
             (re-matches #"[0-9a-f]{88}" s))
        s

        :else nil))))

(def ^:private keystore-idb-name "bitecho-keystore")
(def ^:private keystore-idb-store "keys")

(defn- open-keystore-idb!
  "Opens the `bitecho-keystore` IndexedDB v1 handle and invokes `(on-open db resolve)` on success.
   Ensures the `keys` object store exists on upgrade and resolves `on-error-val` on failure."
  [idb on-error-val on-open]
  (js/Promise.
   (fn [resolve _]
     (try
       (let [req (.call (gobj/get idb "open") idb keystore-idb-name 1)]
         (gobj/set req "onupgradeneeded"
                   (fn [ev]
                     (let [db (gobj/get (gobj/get ev "target") "result")]
                       (when (and db (not (.contains (gobj/get db "objectStoreNames") keystore-idb-store)))
                         (.call (gobj/get db "createObjectStore") db keystore-idb-store)))))
         (gobj/set req "onsuccess"
                   (fn [ev]
                     (on-open (gobj/get (gobj/get ev "target") "result") resolve)))
         (gobj/set req "onerror" (fn [_] (resolve on-error-val))))
       (catch :default _ (resolve on-error-val))))))

(defn- put-keystore-idb!
  "Writes `record` to the `primary` slot of `bitecho-keystore` via `open-keystore-idb!`."
  [idb record]
  (open-keystore-idb!
   idb false
   (fn [db resolve]
     (try
       (let [tx (.call (gobj/get db "transaction") db keystore-idb-store "readwrite")
             store (.call (gobj/get tx "objectStore") tx keystore-idb-store)]
         (.call (gobj/get store "put") store record "primary")
         (gobj/set tx "oncomplete" (fn [_] (resolve true)))
         (gobj/set tx "onerror" (fn [_] (resolve false))))
       (catch :default _ (resolve false))))))

(defn persist-webcrypto-keypair-idb!
  "Best-effort stores a non-extractable WebCrypto `CryptoKey` handle in IndexedDB (`bitecho-keystore`)
   under canonical 88-hex SPKI pubkey format."
  [pub-hex crypto-priv-key]
  (let [spki-hex (or (normalize-ed25519-spki-hex pub-hex) pub-hex)
        gt js/globalThis
        idb (when gt (gobj/get gt "indexedDB"))]
    (if-not (and idb (fn? (gobj/get idb "open")))
      (js/Promise.resolve false)
      (put-keystore-idb! idb #js {"pubkey" spki-hex "privateKey" crypto-priv-key}))))

(defn persist-wrapped-seed-webcrypto-idb!
  "Encrypts `privkey-bytes` (and optional `domain-sec`) under a newly generated non-extractable
   WebCrypto AES-GCM-256 `CryptoKey` and stores the wrapped ciphertext + non-extractable `wrapKey`
   in IndexedDB (`bitecho-keystore`). Raw private key bytes never touch plaintext storage, while
   allowing full synchronous signing + deterministic `derive-domain-key` across page refreshes
   (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP` M2 + L1)."
  ([pub-hex privkey-bytes]
   (persist-wrapped-seed-webcrypto-idb! pub-hex privkey-bytes nil))
  ([pub-hex privkey-bytes domain-sec]
   (let [spki-hex (or (normalize-ed25519-spki-hex pub-hex) pub-hex)
         gt js/globalThis
         c (when gt (gobj/get gt "crypto"))
         subtle (when c (gobj/get c "subtle"))
         idb (when gt (gobj/get gt "indexedDB"))
         gen-fn (when subtle (gobj/get subtle "generateKey"))
         enc-fn (when subtle (gobj/get subtle "encrypt"))
         grv (when c (gobj/get c "getRandomValues"))]
     (if-not (and idb (fn? (gobj/get idb "open")) (fn? gen-fn) (fn? enc-fn) (fn? grv) (some? privkey-bytes))
       (js/Promise.resolve false)
       (let [iv (js/Uint8Array. 12)
             _ (.call grv c iv)
             dom-u8 (or domain-sec
                        (let [b (js/Uint8Array. 32)]
                          (.call grv c b)
                          b))
             dom-iv (js/Uint8Array. 12)
             _ (.call grv c dom-iv)]
         (-> (.call gen-fn subtle #js {:name "AES-GCM" :length 256} false #js ["encrypt" "decrypt"])
             (.then (fn [wrap-key]
                      (-> (.call enc-fn subtle #js {:name "AES-GCM" :iv iv} wrap-key privkey-bytes)
                          (.then (fn [ct-seed]
                                   (-> (.call enc-fn subtle #js {:name "AES-GCM" :iv dom-iv} wrap-key dom-u8)
                                       (.then (fn [ct-dom]
                                                (put-keystore-idb!
                                                 idb
                                                 #js {"pubkey" spki-hex
                                                      "wrapKey" wrap-key
                                                      "iv" iv
                                                      "wrappedSeed" (js/Uint8Array. ct-seed)
                                                      "domainIv" dom-iv
                                                      "wrappedDomainSec" (js/Uint8Array. ct-dom)})))))))))
             (.catch (fn [_] false))))))))

(defn load-webcrypto-keypair-idb!
  "Loads a persisted WebCrypto keystore record (wrapped AES-GCM seed or legacy non-extractable
   Ed25519 `CryptoKey`) from IndexedDB (`bitecho-keystore`)."
  []
  (let [gt js/globalThis
        idb (when gt (gobj/get gt "indexedDB"))]
    (if-not (and idb (fn? (gobj/get idb "open")))
      (js/Promise.resolve {:ok? false :error :indexeddb-unavailable})
      (open-keystore-idb!
       idb {:ok? false :error :webcrypto-idb-open-error}
       (fn [db resolve]
         (try
           (if (or (nil? db) (not (.contains (gobj/get db "objectStoreNames") keystore-idb-store)))
             (resolve {:ok? false :error :webcrypto-idb-empty})
             (let [tx (.call (gobj/get db "transaction") db keystore-idb-store "readonly")
                   store (.call (gobj/get tx "objectStore") tx keystore-idb-store)
                   greq (.call (gobj/get store "get") store "primary")]
               (gobj/set greq "onsuccess"
                         (fn [gev]
                           (let [rec (gobj/get (gobj/get gev "target") "result")
                                 pk (when rec (gobj/get rec "pubkey"))
                                 norm-pk (normalize-ed25519-spki-hex pk)
                                 priv-k (when rec (gobj/get rec "privateKey"))
                                 wrap-k (when rec (gobj/get rec "wrapKey"))
                                 iv (when rec (gobj/get rec "iv"))
                                 wrapped-seed (when rec (gobj/get rec "wrappedSeed"))
                                 dom-iv (when rec (gobj/get rec "domainIv"))
                                 wrapped-dom (when rec (gobj/get rec "wrappedDomainSec"))]
                             (cond
                               (and (string? norm-pk) (some? wrap-k) (some? iv) (some? wrapped-seed))
                               (resolve {:ok? true
                                         :mode :wrapped-seed
                                         :pubkey norm-pk
                                         :wrap-key wrap-k
                                         :iv iv
                                         :wrapped-seed wrapped-seed
                                         :domain-iv dom-iv
                                         :wrapped-domain-sec wrapped-dom})

                               (and (string? norm-pk) (some? priv-k))
                               (resolve {:ok? true
                                         :mode :ed25519-cryptokey
                                         :pubkey norm-pk
                                         :private-key priv-k})

                               :else
                               (resolve {:ok? false :error :webcrypto-idb-empty})))))
               (gobj/set greq "onerror" (fn [_] (resolve {:ok? false :error :webcrypto-idb-read-error})))))
           (catch :default _ (resolve {:ok? false :error :webcrypto-idb-read-error}))))))))

(defn- apply-webcrypto-restored-identity!
  "Applies a restored non-extractable WebCrypto identity onto `node-atom` and notifies UI."
  [node-atom stored-pk provider extra-attrs]
  (when node-atom
    (swap! node-atom
           (fn [n]
             (-> (merge n
                        {:pubkey stored-pk
                         :key-provider provider
                         :webcrypto-non-extractable? true
                         :keystore-security-tier :webcrypto-non-extractable}
                        extra-attrs)
                 (assoc-in [:light-state :pubkey] stored-pk)
                 (assoc-in [:light-state :keystore-security-tier] :webcrypto-non-extractable)))))
  (notify-ui-listeners!))

(defn restore-webcrypto-key-provider-from-idb!
  "Restores a persisted WebCrypto keystore record from IndexedDB (`bitecho-keystore`) onto
   `node-atom` when its canonical SPKI pubkey matches the node's restored `:pubkey` (or when
   the node has no pubkey yet).
   - For `:wrapped-seed` records: decrypts with the non-extractable AES-GCM `wrapKey`, restoring
     both synchronous `[:keypair :private-key]` (unblocking post-refresh transfers/offers/broadcasts)
     and deterministic `domain-sec` across reloads.
   - For legacy `:ed25519-cryptokey` records: restores `make-browser-webcrypto-key-provider`.
   Fails closed with a counted `:webcrypto-idb-pubkey-mismatch` diagnostic on mismatch and
   notifies UI listeners after restoring."
  [node-atom]
  (-> (load-webcrypto-keypair-idb!)
      (.then (fn [res]
               (if-not (:ok? res)
                 res
                 (let [stored-pk (:pubkey res)
                       cur-node (when node-atom @node-atom)
                       expected-pk (normalize-ed25519-spki-hex
                                    (or (:pubkey cur-node)
                                        (get-in cur-node [:light-state :pubkey])))]
                   (if (and (string? expected-pk)
                            (not= expected-pk stored-pk))
                     (do
                       (when node-atom
                         (inc-ls-diag! node-atom :webcrypto-idb-pubkey-mismatch))
                       {:ok? false
                        :error :webcrypto-idb-pubkey-mismatch
                        :expected-pubkey expected-pk
                        :stored-pubkey stored-pk})
                     (if (= :wrapped-seed (:mode res))
                       (let [subtle (global-crypto-subtle)
                             dec-fn (when subtle (gobj/get subtle "decrypt"))]
                         (if-not (fn? dec-fn)
                           (js/Promise.resolve {:ok? false :error :webcrypto-decrypt-unavailable})
                           (-> (.call dec-fn subtle #js {:name "AES-GCM" :iv (:iv res)} (:wrap-key res) (:wrapped-seed res))
                               (.then (fn [seed-ab]
                                        (let [seed-u8 (js/Uint8Array. seed-ab)
                                              pub-u8 (fressian/hex->bytes stored-pk)
                                              dom-prom (if (and (:domain-iv res) (:wrapped-domain-sec res))
                                                         (-> (.call dec-fn subtle #js {:name "AES-GCM" :iv (:domain-iv res)}
                                                                    (:wrap-key res) (:wrapped-domain-sec res))
                                                             (.then #(js/Uint8Array. %))
                                                             (.catch (fn [_]
                                                                       (when node-atom
                                                                         (inc-ls-diag! node-atom :webcrypto-domain-sec-unwrap-failed))
                                                                       nil)))
                                                         (js/Promise.resolve nil))]
                                          (.then dom-prom
                                                 (fn [dom-u8]
                                                   (let [provider (kp/make-memory-key-provider seed-u8 :webcrypto-non-extractable)
                                                         kp-map {:public-key pub-u8 :private-key seed-u8}]
                                                     (apply-webcrypto-restored-identity!
                                                      node-atom stored-pk provider
                                                      {:keypair kp-map :webcrypto-domain-secret dom-u8})
                                                     {:ok? true
                                                      :mode :wrapped-seed
                                                      :provider provider
                                                      :pubkey stored-pk
                                                      :domain-secret dom-u8
                                                      :tier :webcrypto-non-extractable}))))))
                               (.catch (fn [_]
                                         {:ok? false :error :webcrypto-unwrap-failed})))))
                       (let [priv-k (:private-key res)
                             pub-u8 (fressian/hex->bytes stored-pk)
                             gt js/globalThis
                             c (when gt (gobj/get gt "crypto"))
                             domain-sec (random-domain-secret c)
                             provider (make-browser-webcrypto-key-provider pub-u8 priv-k domain-sec :webcrypto-non-extractable)]
                         (apply-webcrypto-restored-identity!
                          node-atom stored-pk provider
                          {:webcrypto-key priv-k})
                         {:ok? true
                          :mode :ed25519-cryptokey
                          :provider provider
                          :pubkey stored-pk
                          :tier :webcrypto-non-extractable})))))))))

(defn recover-from-webcrypto
  "Public JS/CLJS helper to recover a persisted non-extractable WebCrypto key handle from IndexedDB
   after page refresh (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP`). Returns a Promise resolving to a JS object."
  ([] (recover-from-webcrypto @active-node-atom))
  ([node-atom]
   (-> (restore-webcrypto-key-provider-from-idb! (active-na node-atom))
       (.then (fn [res]
                (clj->js (cond-> {"ok" (boolean (:ok? res))}
                           (:pubkey res) (assoc "pubkey" (:pubkey res))
                           (:tier res) (assoc "keystore_security_tier" (name (:tier res)))
                           (:error res) (assoc "error" (name (:error res))))))))))

(defn- create-browser-webcrypto-key-provider!
  "Asynchronously creates a non-extractable Ed25519 WebCrypto `BrowserWebCryptoKeyProvider`
   (persisted to IndexedDB when available). Falls back cleanly to `make-memory-key-provider`
   (`:ephemeral-memory`) with a `:webcrypto-ed25519-unavailable` diagnostic when unsupported."
  [node-atom]
  (let [c (when js/globalThis (gobj/get js/globalThis "crypto"))
        subtle (when c (gobj/get c "subtle"))
        gen-fn (when subtle (gobj/get subtle "generateKey"))
        exp-fn (when subtle (gobj/get subtle "exportKey"))]
    (if-not (and (fn? gen-fn) (fn? exp-fn))
      (do
        (when node-atom
          (inc-ls-diag! node-atom :webcrypto-ed25519-unavailable))
        (js/Promise.resolve {:ok? false :error :webcrypto-ed25519-unavailable :tier :ephemeral-memory}))
      (-> (.call gen-fn subtle #js {:name "Ed25519"} false #js ["sign" "verify"])
          (.then (fn [kp-js]
                   (let [pub-k (gobj/get kp-js "publicKey")
                         priv-k (gobj/get kp-js "privateKey")]
                     (-> (.call exp-fn subtle "raw" pub-k)
                         (.then (fn [pub-ab]
                                  (let [pub-u8 (js/Uint8Array. pub-ab)
                                        raw-hex (str/lower-case (fressian/bytes->hex pub-u8))
                                        spki-hex (normalize-ed25519-spki-hex raw-hex)
                                        spki-u8 (fressian/hex->bytes spki-hex)
                                        domain-sec (random-domain-secret c)
                                        provider (make-browser-webcrypto-key-provider spki-u8 priv-k domain-sec :webcrypto-non-extractable)]
                                    (-> (persist-webcrypto-keypair-idb! spki-hex priv-k)
                                        (.then (fn [persisted?]
                                                 (when node-atom
                                                   (swap! node-atom
                                                          (fn [n]
                                                            (-> n
                                                                (assoc :pubkey spki-hex
                                                                       :key-provider provider
                                                                       :webcrypto-non-extractable? true
                                                                       :webcrypto-key priv-k
                                                                       :keystore-security-tier :webcrypto-non-extractable)
                                                                (assoc-in [:keypair :public-key] spki-u8)
                                                                (assoc-in [:light-state :pubkey] spki-hex)
                                                                (assoc-in [:light-state :keystore-security-tier] :webcrypto-non-extractable)))))
                                                 (notify-ui-listeners!)
                                                 {:ok? true
                                                  :provider provider
                                                  :pubkey spki-hex
                                                  :tier :webcrypto-non-extractable
                                                  :persisted-idb? persisted?}))))))))))
          (.catch (fn [e]
                    (when node-atom
                      (inc-ls-diag! node-atom :webcrypto-ed25519-unavailable))
                    {:ok? false
                     :error :webcrypto-ed25519-unavailable
                     :detail (err-msg e)
                     :tier :ephemeral-memory}))))))

(defn- active-browser-key-provider
  "Returns the active `IKeyProvider` for `node` (never exposing raw private-key bytes to callers).
   Returns a locked provider (`:webauthn-locked`) when unlocked key material is absent."
  [node]
  (let [pub-hex (or (get-in node [:light-state :pubkey])
                    (when-let [pk (get-in node [:keypair :public-key])]
                      (fressian/bytes->hex pk)))
        priv (get-in node [:keypair :private-key])]
    (cond
      (:key-provider node)
      (:key-provider node)

      (and (true? (get-in node [:webauthn :prf-active?]))
           (some? (get-in node [:webauthn :credential-id]))
           (some? (:webcrypto-key node))
           (some? (get-in node [:webauthn :prf-secret])))
      (make-webauthn-prf-key-provider
       (get-in node [:webauthn :credential-id])
       (get-in node [:keypair :public-key])
       (:webcrypto-key node)
       (get-in node [:webauthn :prf-secret]))

      (some? priv)
      (kp/make-memory-key-provider priv (detect-browser-keystore-tier node))

      :else
      (kp/make-locked-key-provider pub-hex))))

(defn get-status
  "Returns canonical `bitecho.status/v1` status via `bitecho.status.core/render-status`
   projected with backwards-compatible browser camelCase aliases (BIP-022 Stage B Row 4; Rules 4 & 5)."
  ([] (get-status @active-node-atom))
  ([node-atom]
   (when node-atom
     (let [node @node-atom
           now-ms (.now js/Date)
           mesh-conns (:mesh-conns node)
           light-st (:light-state node)
           channels (:active-channels node)
           open-channels (into [] (keep (fn [[k dc]]
                                          (let [pid (if (or (keyword? k) (symbol? k)) (name k) (str k))
                                                peer-phase (get-in mesh-conns [:peers pid :phase])]
                                            (when (and dc
                                                       (= (.-readyState dc) "open")
                                                       (or (nil? peer-phase) (= :open peer-phase)))
                                              pid)))
                                        channels))
           pubkey-hex (or (get-in light-st [:pubkey])
                          (when-let [kp (:keypair node)]
                            (when (:public-key kp)
                              (fressian/bytes->hex (:public-key kp)))))]
       (clj->js
        (browser/assemble-browser-status
         node
         {:now-ms now-ms
          :open-channels open-channels
          :pubkey-hex pubkey-hex
          :keystore-security-tier (detect-browser-keystore-tier node)
          :hardware-locked? (browser-hardware-locked? node)
          :default-petnames default-petnames
          :cache-storage (merge (cache/cache-storage-summary @browser/*browser-cache-index*)
                                {:cache-budget-bytes cache/default-browser-max-cache-bytes})
          :format-recent-events-fn format-recent-events-js
          :format-peers-fn format-peer-diagnostics-js
          :redact-fn redact-for-js}))))))

(def build-p2p-link-bind-envelope
  "Canonical alias for `hub-msg/build-p2p-link-bind-envelope` (Wave 21C)."
  hub-msg/build-p2p-link-bind-envelope)
(def verify-p2p-link-bind
  "Canonical alias for `hub-msg/verify-p2p-link-bind` (Wave 21C)."
  hub-msg/verify-p2p-link-bind)

(defn- dispatch-mesh-peer-event!
  "Single-authority Rule 4/5 dispatcher updating `[:mesh-conns]` inside `node-atom` via pure
   `browser/transition-mesh-peer`, syncing `[:conn]` to the primary/aggregate peer view,
   executing effects outside `swap!`, and notifying UI listeners on lifecycle/diagnostic changes."
  [node-atom peer-id event effect-handler-fn]
  (when node-atom
    (let [effects-box (volatile! nil)]
      (swap! node-atom
             (fn [curr]
               (let [mesh0 (or (:mesh-conns curr) (browser/initial-mesh-conns-state))
                     [mesh1 effs] (browser/transition-mesh-peer mesh0 peer-id event)
                     primary-conn (or (get-in mesh1 [:peers "node1"])
                                      (get-in mesh1 [:peers (str peer-id)])
                                      (:conn curr))]
                 (vreset! effects-box effs)
                 (cond-> (assoc curr :mesh-conns mesh1)
                   primary-conn (assoc :conn primary-conn)))))
      (let [effs @effects-box]
        (when effect-handler-fn
          (doseq [eff effs]
            (effect-handler-fn eff)))
        (doseq [eff effs]
          (when (= :diagnose (:type eff))
            (emit-browser-event! node-atom
                                 {:type "diagnose"
                                  :kind (:kind eff)
                                  :reason (browser/kget eff :reason :error)
                                  :from (or (:peer-id eff) peer-id)
                                  :generation (:generation eff)
                                  :timestamp-ms (or (:timestamp-ms event) (.now js/Date))})))
        (when (contains? #{:open :close :dial-failed :ice-state-change :connection-state-change} (:type event))
          (let [peer-st (get-in @node-atom [:mesh-conns :peers peer-id])]
            (emit-browser-event! node-atom
                                 {:type "status"
                                  :phase (:phase peer-st)
                                  :generation (:generation peer-st)
                                  :from peer-id
                                  :text (name (:type event))
                                  :timestamp-ms (or (:timestamp-ms event) (.now js/Date))})))
        (when (or (contains? #{:open :close :dial-failed :ice-state-change :connection-state-change} (:type event))
                  (some #(= :diagnose (:type %)) effs))
          (notify-ui-listeners!))
        effs))))

(declare hydrate-browser-live-mldsa65!)

(defn- encode-browser-wire-envelope!
  "Single-authority browser outbound Envelope v2 wire encoder (Gate G-A / Wave 49b).
   Unconditionally wraps outbound agent envelopes as `:v 2` using unlocked `:mldsa65-signer`.
   Fails closed (emits counted `:diagnose` and returns `nil`) when PQC signer is missing/fails."
  ([node-atom env] (encode-browser-wire-envelope! node-atom env nil))
  ([node-atom env peer-id]
   (when (and node-atom (not (:live-mldsa65 @node-atom)))
     (hydrate-browser-live-mldsa65! node-atom))
   (let [node (when node-atom @node-atom)
         res (browser/upgrade-browser-outbound-envelope
              node env (when peer-id {:peer-id peer-id}) core-mesh/wrap-agent-event-detailed)]
     (when (and node-atom (:counter-k res))
       (swap! node-atom browser/bump-browser-env2-counter (:counter-k res)))
     (if-let [out-env (:envelope res)]
       (core-mesh/encode-agent-envelope-wire out-env)
       (do
         (when (and node-atom (:diagnose res))
           (emit-browser-event! node-atom (assoc (:diagnose res) :timestamp-ms (.now js/Date))))
         nil)))))

(defn- send-to-all-channels!
  "Sends wire envelope to all healthy open validator DataChannels or falls back to HTTPS relay.
   For `:p2p-broadcast?` envelopes (BIP-020 Catch 2), ALSO unconditionally fans out to HTTPS
   `/relay/v1/send` when `:relay-url` is configured even if validator DataChannels are open.
   Returns `{:mesh-submitted? bool :mesh-peers-targeted int :error str-or-nil}` (BIP-020 Catch 1/2)."
  [node-atom env]
  (let [node @node-atom
        channels (:active-channels node)
        mesh-peers (get-in node [:mesh-conns :peers] {})
        relay-url (:relay-url node)
        dual-relay? (boolean (and (hub-dispatch/env-routing-hint env :p2p-broadcast?)
                                  (string? relay-url)
                                  (not (str/blank? relay-url))))
        wire-bytes (encode-browser-wire-envelope! node-atom env nil)
        open-dcs (filter (fn [[nid dc]]
                           (let [pid (if (or (keyword? nid) (symbol? nid)) (name nid) (str nid))
                                 p-phase (get-in mesh-peers [pid :phase])]
                             (and dc
                                  (= (.-readyState dc) "open")
                                  (or (nil? p-phase) (= :open p-phase)))))
                         channels)]
    (if (seq open-dcs)
      (let [sent-cnt (reduce
                      (fn [acc [nid dc]]
                        (try
                          (.send dc wire-bytes)
                          (inc acc)
                          (catch :default err
                            (let [cur-gen (long (or (get-in @node-atom [:mesh-conns :peers nid :generation]) 0))]
                              (dispatch-mesh-peer-event!
                               node-atom
                               nid
                               {:type :dial-failed
                                :generation cur-gen
                                :error (str "send-failed:" err)
                                :timestamp-ms (.now js/Date)}
                               nil))
                            acc)))
                      0
                      open-dcs)
            _ (when dual-relay?
                (submit-relay-envelope! relay-url env nil))]
        (cond
          (pos? sent-cnt)
          {:mesh-submitted? true
           :mesh-peers-targeted (if dual-relay? (inc sent-cnt) sent-cnt)
           :relay-dual-fanout? dual-relay?
           :error nil}

          dual-relay?
          {:mesh-submitted? true
           :mesh-peers-targeted 1
           :relay-dual-fanout? true
           :error nil}

          :else
          {:mesh-submitted? false :mesh-peers-targeted 0 :error "all-mesh-channel-sends-failed"}))
      (if (ln-shared/non-blank-str? relay-url)
        (do
          (submit-relay-envelope! relay-url env nil)
          {:mesh-submitted? true :mesh-peers-targeted 1 :relay-dual-fanout? false :error nil})
        ;; Rule 5: Never drop outbound envelopes silently when no channels or relay are open
        (let [target-pid (if (contains? (get-in @node-atom [:mesh-conns :peers]) "node1") "node1" "mesh")
              cur-gen (long (or (get-in @node-atom [:mesh-conns :peers target-pid :generation]) 0))]
          (dispatch-mesh-peer-event!
           node-atom
           target-pid
           {:type :send
            :generation cur-gen
            :envelope env
            :timestamp-ms (.now js/Date)}
           nil)
          {:mesh-submitted? false :mesh-peers-targeted 0 :error "no-open-mesh-channels"})))))

(defn route-browser-envelope!
  "Routes an outgoing envelope with unconditional dual-fanout for broadcasts (BIP-020 Catch 2)
   and zero silent `.send` catch blocks (Rule 5).
   Returns `{:mesh-submitted? :p2p-direct? :mesh-peers-targeted :p2p-peers-targeted :error}`."
  [node-atom env]
  (let [record-p2p-send-failed!
        (fn [reason peer-id]
          (inc-ls-diag! node-atom :p2p-send-failed)
          (emit-browser-event! node-atom (cond-> {:type "diagnose" :kind :p2p-send-failed :reason reason :timestamp-ms (.now js/Date)}
                                           peer-id (assoc :peer-id peer-id))))
        mesh-fallback! #(assoc (send-to-all-channels! node-atom env) :p2p-direct? false :p2p-peers-targeted 0)]
    (cond
      (hub-dispatch/env-routing-hint env :p2p-broadcast?)
      (let [open-chans (into [] (keep (fn [e] (when-let [dc (:channel e)] (when (= (.-readyState dc) "open") dc)))
                                      (vals (or (:p2p-channels @node-atom) {}))))
            wire-bytes (encode-browser-wire-envelope! node-atom env nil)
            p2p-sent (reduce (fn [acc dc]
                               (try (.send dc wire-bytes) (inc acc)
                                    (catch :default err
                                      (record-p2p-send-failed! (str "p2p-broadcast-send-failed:" err) nil)
                                      acc)))
                             0 open-chans)
            ;; BIP-020 Catch 2: ALWAYS fan out unconditionally to validator mesh/relay as well
            mesh-res (send-to-all-channels! node-atom env)]
        {:mesh-submitted? (boolean (:mesh-submitted? mesh-res))
         :p2p-direct? (pos? p2p-sent)
         :mesh-peers-targeted (long (or (:mesh-peers-targeted mesh-res) 0))
         :p2p-peers-targeted p2p-sent
         :error (when-not (or (:mesh-submitted? mesh-res) (pos? p2p-sent))
                  (or (:error mesh-res) "broadcast-fanout-failed"))})

      (hub-dispatch/env-routing-hint env :p2p-direct?)
      (let [peer-pk (hub-common/normalize-pubkey-hex (hub-dispatch/env-routing-hint env :p2p-peer))
            p2p-sid (hub-dispatch/env-routing-hint env :p2p-session-id)
            entry (get-in @node-atom [:p2p-channels peer-pk])
            dc (:channel entry)]
        (if (and dc (= (.-readyState dc) "open"))
          (let [wire-bytes (encode-browser-wire-envelope! node-atom env peer-pk)
                p2p-ok? (try (.send dc wire-bytes) true
                             (catch :default err
                               (record-p2p-send-failed! (str "p2p-direct-send-failed:" err) peer-pk)
                               false))]
            (if p2p-ok?
              (do
                (apply-p2p-liveness-event! node-atom {:type :p2p-tx :peer-pk peer-pk
                                                      :session-id (or p2p-sid (:session-id entry))
                                                      :generation (long (or (:generation entry) 1))
                                                      :expects-ack? (browser/p2p-tx-expects-ack? env)
                                                      :now-ms (.now js/Date)})
                {:mesh-submitted? false :p2p-direct? true :mesh-peers-targeted 0 :p2p-peers-targeted 1 :error nil})
              (mesh-fallback!)))
          (do
            (when p2p-sid
              (set-p2p-channel-state node-atom p2p-sid false {:error "no-direct-route"}))
            (mesh-fallback!))))

      :else (mesh-fallback!))))

(defn- close-browser-p2p-peer!
  "Generation & session-id guarded browser P2P teardown (`Wave 12A` / Axiom M1 & L1).
   Closes BOTH DataChannel and RTCPeerConnection (DTLS `close_notify`) idempotently,
   counting `:p2p-peer-closed`, `:p2p-transport-close-failed`, or `:p2p-close-peer-stale-ignored`."
  [node-atom close-info]
  (when (and node-atom @node-atom (map? close-info))
    (let [pk (when-let [raw-pk (browser/kget close-info :peer-pk :peer)]
               (hub-common/normalize-pubkey-hex raw-pk))
          entry (when pk (get-in @node-atom [:p2p-channels pk]))
          decision (ln-shared/decide-p2p-peer-close entry close-info)]
      (case (:action decision)
        :close
        (let [close-res (browser/close-p2p-channel-and-transport! entry)]
          (swap! node-atom
                 (fn [curr]
                   (-> curr
                       (update :p2p-channels dissoc pk)
                       (update :light-state
                               (fn [ls]
                                 (cond-> (hub-common/bump-diag ls :p2p-peer-closed)
                                   (:error close-res) (hub-common/bump-diag :p2p-transport-close-failed)))))))
          (browser/cleanup-p2p-dial-conn! node-atom (or (:dial-peer-key entry) pk) (:dial-gen entry))
          close-res)

        :ignore-stale
        (do
          (swap! node-atom update :light-state
                 (fn [ls]
                   (-> ls
                       (hub-common/bump-diag :p2p-close-peer-stale-ignored)
                       (hub-common/bump-diag :ignored-stale))))
          decision)

        decision))))

(defn- apply-p2p-liveness-event!
  "BUG-WEBRTC-ASYMMETRIC-P2P-FAILOVER: Drives pure single-authority `browser/transition-p2p-liveness`
   on `node-atom` and executes resulting `:close-p2p-peer`, `:downgrade-to-mesh`, and `:diagnose` effects."
  [node-atom event]
  (when (deref-safe node-atom)
    (let [[next-st effs] (browser/transition-p2p-liveness (:p2p-liveness @node-atom) event)]
      (swap! node-atom assoc :p2p-liveness next-st)
      (doseq [eff effs]
        (case (:effect eff)
          :close-p2p-peer
          (close-browser-p2p-peer! node-atom eff)

          :downgrade-to-mesh
          (when-let [sid (:session-id eff)]
            (set-p2p-channel-state node-atom sid false
                                   (cond-> {:error (or (:reason eff) "p2p-failover")}
                                     (some? (:generation eff)) (assoc :generation (:generation eff)))))

          :diagnose
          (let [reason (or (:reason eff) :p2p-liveness-diagnose)]
            (inc-ls-diag! node-atom reason)
            (emit-browser-event! node-atom {:type "diagnose"
                                            :kind reason
                                            :peer-id (:peer-pk eff)
                                            :session-id (:session-id eff)
                                            :reason (name reason)
                                            :timestamp-ms (.now js/Date)}))
          nil)))))

(defn dial-browser-p2p-peer!
  "Dials a remote P2P candidate peer via WebRTC DataChannel in the browser per Rule 4."
  [node-atom dial-info]
  (when (and node-atom dial-info)
    (let [peer-pk (hub-common/normalize-pubkey-hex (:peer dial-info))
          sid (:session-id dial-info)
          existing-entry (get-in @node-atom [:p2p-channels peer-pk])
          existing-dc (:channel existing-entry)]
      (if (and existing-dc (= (.-readyState existing-dc) "open"))
        (set-p2p-channel-state node-atom sid true nil)
        (let [raw-candidates (or (:remote-candidates dial-info) [])
              disco-st (get-in @node-atom [:conn :disco])
              disco-plan (when disco-st
                           (disco/plan-dial-targets disco-st peer-pk :browser raw-candidates))
              _ (when (seq (:effects disco-plan))
                  (swap! node-atom
                         (fn [st]
                           (reduce (fn [acc eff]
                                     (update-in acc [:diagnostics (or (:reason eff) :disco-diagnose)] inc0))
                                   st
                                   (:effects disco-plan)))))
              candidates (if (and disco-plan (seq (:targets disco-plan)))
                           (:targets disco-plan)
                           raw-candidates)
              parsed-candidates (keep #(hub-msg/parse-p2p-candidate % nil) candidates)
              udp-candidates (vec (filter #(= :udp (or (:transport %) :udp)) parsed-candidates))
              cand (first udp-candidates)]
          (if-not cand
            (set-p2p-channel-state node-atom sid false {:error "no-valid-candidates"})
            (let [p2p-conn-atom (server-shared/make-atom-cursor node-atom [:p2p-dial-conns peer-pk])
                  tr-name (name (or (:transport cand) :udp))
                  target-url (str tr-name "://" (:host cand) ":" (:port cand))
                  answer-sdp (browser/format-p2p-sdp-answer dial-info udp-candidates)
                  res (browser/connect-webrtc!
                       p2p-conn-atom
                       {:peer-id peer-pk
                        :target-url target-url
                        :answer-sdp answer-sdp
                        :channel-label "bitecho-p2p"
                        :dispatch! (fn [ev eff-fn]
                                     (browser/dispatch-p2p-dial-conn-event!
                                      node-atom
                                      peer-pk
                                      ev
                                      eff-fn
                                      {:subnet-id (:subnet-id @node-atom)
                                       :max-conns state-root/default-max-p2p-peers}))
                        :on-diagnose (fn [eff]
                                       (when (and (= :ignored-stale (:kind eff))
                                                  (not (:counted? eff)))
                                         (swap! node-atom update :light-state hub-common/bump-diag :ignored-stale)))
                        :on-close (fn [{:keys [generation]}]
                                    (browser/cleanup-p2p-dial-conn! node-atom peer-pk generation))
                        :on-open
                        (fn [{:keys [channel transport generation]}]
                          (let [st-snap @node-atom
                                my-gen (browser/next-p2p-peer-generation
                                        (:p2p-channels st-snap)
                                        (:p2p-liveness st-snap)
                                        peer-pk)
                                new-entry {:channel channel
                                           :transport transport
                                           :conn-atom p2p-conn-atom
                                           :dial-gen generation
                                           :dial-peer-key peer-pk
                                           :session-id sid
                                           :generation my-gen}
                                effs-box (volatile! [])]
                            (swap! node-atom
                                   (fn [st]
                                     (let [cur (or (:p2p-channels st) {})
                                           order (or (::p2p-order (meta cur)) (vec (keys cur)))
                                           [reg' effs] (state-root/admit-bounded-peer
                                                        {:entries cur :order order}
                                                        peer-pk
                                                        new-entry
                                                        {:max-peers state-root/default-max-p2p-peers
                                                         :registry-name :shell/p2p-channels})]
                                       (vreset! effs-box effs)
                                       (assoc st :p2p-channels (with-meta (:entries reg') {::p2p-order (:order reg')})))))
                            (doseq [eff @effs-box]
                              (case (:effect eff)
                                :close-peer
                                (let [cr (browser/close-p2p-channel-and-transport! (:entry eff))]
                                  (when (:error cr)
                                    (swap! node-atom update :light-state hub-common/bump-diag :p2p-transport-close-failed)))
                                :diagnose
                                (swap! node-atom update :light-state hub-common/bump-diag (:reason eff))
                                nil))
                            (try
                              (.addEventListener channel "close"
                                                 (fn [_]
                                                   (let [cur-gen (long (or (get-in @node-atom [:p2p-channels peer-pk :generation]) 0))]
                                                     (if (and (pos? cur-gen) (< my-gen cur-gen))
                                                       (swap! node-atom update :light-state hub-common/bump-diag :ignored-stale)
                                                       (do
                                                         (close-browser-p2p-peer! node-atom {:peer-pk peer-pk :session-id sid :generation my-gen})
                                                         (set-p2p-channel-state node-atom sid false {:error "channel-closed" :generation my-gen}))))))
                              (catch :default _ nil))
                            (let [local-pub (ls-get node-atom :pubkey)
                                  local-priv (get-in @node-atom [:keypair :private-key])
                                  bind-env (build-p2p-link-bind-envelope local-pub local-priv sid)
                                  wire-bytes (encode-browser-wire-envelope! node-atom bind-env peer-pk)]
                              (try (.send channel wire-bytes) (catch :default _ nil)))
                            (apply-p2p-liveness-event! node-atom {:type :p2p-open
                                                                  :peer-pk peer-pk
                                                                  :session-id sid
                                                                  :generation my-gen
                                                                  :now-ms (.now js/Date)})
                            (set-p2p-channel-state node-atom sid true {:transport tr-name :generation my-gen})))
                        :on-deliver-message
                        (fn [env]
                          (apply-p2p-liveness-event! node-atom {:type :p2p-rx
                                                                :peer-pk peer-pk
                                                                :session-id sid
                                                                :generation (long (or (get-in @node-atom [:p2p-channels peer-pk :generation]) 1))
                                                                :now-ms (.now js/Date)})
                          (handle-inbound-wire-envelope! node-atom env))})]
              (when-not (:ok? res)
                (set-p2p-channel-state node-atom sid false {:error (or (:error res) "p2p-dial-failed")}))
              res)))))))

(defn- open-mesh-peer-ids
  "Returns the set of mesh peer IDs with an currently open WebRTC DataChannel."
  [node-atom]
  (if (deref-safe node-atom)
    (into #{}
          (keep (fn [[nid dc]]
                  (when (and dc (= "open" (.-readyState dc)))
                    (if (keyword? nid) (name nid) (str nid)))))
          (:active-channels @node-atom))
    #{}))

(defn- resolve-wire-rpc!
  "Resolves a pending wire RPC Promise upon receiving an `:rpc-res` frame,
   emitting a counted `:diagnose` `:stale-rpc-res` if the `:req-id` is unknown/expired."
  [node-atom env]
  (let [req-id (str (:req-id env))
        entry (get-in @browser-runtime-atom [:pending-wire-rpcs :pending req-id])]
    (if entry
      (do
        (swap! browser-runtime-atom
               (fn [rt]
                 (-> rt
                     (update-in [:pending-wire-rpcs :pending] dissoc req-id)
                     (update-in [:pending-wire-rpcs :peer-timeouts]
                                browser/reset-peer-rpc-timeouts (:peer-id entry)))))
        (when-let [t (:timer entry)]
          (try (js/clearTimeout t) (catch :default _ nil)))
        ((:resolve entry)
         {:ok (boolean (:ok? env))
          :data (:data env)
          :error (:error env)
          :rpc-res env}))
      (when (deref-safe node-atom)
        (inc-ls-diag! node-atom :stale-rpc-res)))))

(defn- send-wire-rpc-bytes!
  "Sends pre-encoded `wire-bytes` for `rpc-req` over open WebRTC DataChannel `peer-id`."
  [node-atom peer-id wire-bytes rpc-req timeout-ms]
  (js/Promise.
   (fn [resolve _]
     (let [node (when node-atom @node-atom)
           dc (or (get-in node [:active-channels peer-id])
                  (get-in node [:active-channels (keyword peer-id)]))
           req-id (str (:req-id rpc-req))]
       (if-not (and dc (= "open" (.-readyState dc)))
         (resolve {:ok false :error :wire-channel-not-open})
         (let [tid (js/setTimeout
                    (fn []
                      (when (get-in @browser-runtime-atom [:pending-wire-rpcs :pending req-id])
                        (swap! browser-runtime-atom update-in [:pending-wire-rpcs :pending] dissoc req-id)
                        (when (deref-safe node-atom)
                          (inc-ls-diag! node-atom :wire-rpc-timeout)
                          (let [redial-box (volatile! false)]
                            (swap! browser-runtime-atom
                                   (fn [rt]
                                     (let [res (browser/record-peer-rpc-timeout
                                                (get-in rt [:pending-wire-rpcs :peer-timeouts])
                                                peer-id)]
                                       (vreset! redial-box (true? (:redial? res)))
                                       (assoc-in rt [:pending-wire-rpcs :peer-timeouts] (:counts res)))))
                            (when (and @redial-box
                                       (not (:user-disconnected? @node-atom))
                                       (= :open (get-in @node-atom [:mesh-conns :peers peer-id :phase])))
                              (inc-ls-diag! node-atom :rpc-timeout-redial-triggered)
                              (let [cur-gen (long (or (get-in @node-atom [:mesh-conns :peers peer-id :generation]) 0))]
                                (dispatch-mesh-peer-event!
                                 node-atom
                                 peer-id
                                 {:type :close
                                  :peer-id peer-id
                                  :generation (inc cur-gen)
                                  :cause "consecutive-wire-rpc-timeout"
                                  :timestamp-ms (.now js/Date)}
                                 (fn [eff]
                                   (when (#{:close-node :close-transport} (:type eff))
                                     (browser/close-webrtc-handles! (:channel eff) (:transport eff)))))))))
                        (resolve {:ok false :error :rpc-timeout})))
                    (long (or timeout-ms 4000)))]
           (swap! browser-runtime-atom assoc-in [:pending-wire-rpcs :pending req-id] {:resolve resolve :timer tid :peer-id peer-id})
           (try
             (.send dc wire-bytes)
             (catch :default e
               (swap! browser-runtime-atom update-in [:pending-wire-rpcs :pending] dissoc req-id)
               (try (js/clearTimeout tid) (catch :default _ nil))
               (resolve {:ok false :error (str "wire-rpc-send-failed:" (.-message e))})))))))))

(defn- send-wire-rpc!
  "Signs and sends a canonical `:rpc-req` frame over the open WebRTC DataChannel for `peer-id`."
  [node-atom peer-id rpc-req timeout-ms]
  (let [node (when node-atom @node-atom)
        pubkey (or (get-in node [:light-state :pubkey])
                   (when-let [kp (:keypair node)]
                     (fressian/bytes->hex (:public-key kp))))
        privkey (get-in node [:keypair :private-key])
        signed-env (browser/sign-wire-rpc-envelope rpc-req pubkey privkey)]
    (if (nil? signed-env)
      (js/Promise.resolve {:ok false :error :missing-signing-key})
      (send-wire-rpc-bytes! node-atom peer-id (encode-browser-wire-envelope! node-atom signed-env peer-id) rpc-req timeout-ms))))

(defn execute-browser-wire-keybox-effects!
  "Bounded runtime executor for `:http/fetch-keybox-bundle` on Browser.
   Lazily hydrates `:kem-member-keys` from the unlocked key provider when persisted
   `[:light-state :kem-keys]` exists, resolves artifact base URL from `:relay-url`,
   `[:light-state :relay-url]`, `first (:relay-urls)`, `window.location.origin`, or
   `https://bitecho.org`, and emits a counted Rule 5 `:diagnose`
   `:keybox-fetch-skipped-no-member-keys` when unlocked KEM member keys remain absent."
  [node-atom effs]
  (let [keybox-effs (filterv #(= :http/fetch-keybox-bundle (:effect %)) effs)]
    (when (and node-atom @node-atom (seq keybox-effs))
      (let [_ (when-not (map? (:kem-member-keys @node-atom))
                (hydrate-browser-kem-member-keys! node-atom))
            snap @node-atom
            mkeys (:kem-member-keys snap)
            base (browser/resolve-keybox-artifact-base-url snap (browser-self-origin) browser-artifact-base-url)]
        (cond
          (not (map? mkeys))
          (do
            (inc-ls-diag! node-atom :keybox-fetch-skipped-no-member-keys)
            (emit-diagnose-event! node-atom {:kind :keybox-fetch-skipped-no-member-keys
                                             :reason "keybox-fetch-skipped-no-member-keys"
                                             :subnet-id (:subnet-id (first keybox-effs))})
            (notify-ui-listeners!)
            (js/Promise.resolve nil))

          (and base (exists? js/fetch))
          (js/Promise.all
           (clj->js
            (mapv
             (fn [eff]
               (let [sub (:subnet-id eff)
                     path (:path eff)
                     commit!
                     (fn [outcome]
                       (let [proj-box (volatile! nil)
                             iso-ts (.toISOString (js/Date.))
                             now-ms (.now js/Date)]
                         (swap! node-atom
                                (fn [curr]
                                  (let [proj (browser/project-keybox-commit-outcome
                                              curr eff outcome sub iso-ts now-ms default-petnames)]
                                    (vreset! proj-box proj)
                                    (:node proj))))
                         (when-let [proj @proj-box]
                           (doseq [ev (:browser-events proj)]
                             (emit-browser-event! node-atom ev))
                           (when-let [diag (:diagnose-event proj)]
                             (emit-diagnose-event! node-atom diag))
                           (persist-node-state! @node-atom)
                           (notify-ui-listeners!))))]
                 (-> (browser-read-auth-fetch-async!
                      node-atom
                      (str base "/artifact/v1/pointer?subnet=" (js/encodeURIComponent (str sub))
                           "&path=" (js/encodeURIComponent (str path)))
                      "GET" "/artifact/v1/pointer" sub)
                     (.then (fn [pr]
                              (if-not (and pr (.-ok pr))
                                (commit! {:ok? false :error :keybox-bundle-pointer-failed})
                                (-> (.text pr)
                                    (.then (fn [ptxt]
                                             (let [v (browser/verify-keybox-pointer-payload (parse-pointer-text ptxt) sub path)]
                                               (if-not (:ok? v)
                                                 (commit! {:ok? false :error (:error v)})
                                                 (let [{:keys [cid blob-path]} v]
                                                   (-> (browser-read-auth-fetch-async!
                                                        node-atom
                                                        (str base blob-path "?subnet=" (js/encodeURIComponent (str sub)))
                                                        "GET" blob-path sub)
                                                       (.then (fn [br]
                                                                (if-not (and br (.-ok br))
                                                                  (commit! {:ok? false :error :keybox-bundle-fetch-failed})
                                                                  (-> (.arrayBuffer br)
                                                                      (.then (fn [ab]
                                                                               (let [u8 (js/Uint8Array. ab)]
                                                                                 (if-not (:ok? (browser-cli/verify-artifact-bytes cid u8))
                                                                                   (commit! {:ok? false :error :keybox-bundle-cid-mismatch})
                                                                                   (commit! {:ok? true
                                                                                             :body-bytes u8
                                                                                             :member-keys mkeys
                                                                                             :verify-opts {:subnet-id sub}})))))))))
                                                       (.catch (fn [_] (commit! {:ok? false :error :keybox-bundle-fetch-failed})))))))))
                                    (.catch (fn [_] (commit! {:ok? false :error :keybox-bundle-pointer-failed})))))))
                     (.catch (fn [_] (commit! {:ok? false :error :keybox-bundle-pointer-failed}))))))
             keybox-effs))))))))

(defn handle-inbound-wire-envelope!
  "Processes an incoming wire envelope, updates light state, handles decrypted messages,
   and replies over the WebRTC mesh DataChannel."
  [node-atom env]
  (when (and node-atom env)
    (let [decode-res (if (and (not (map? env)) (fressian/bytes? env))
                       (browser/decode-browser-wire-bounded env)
                       {:ok? true
                        :value env
                        :env2-kind (browser/classify-inbound-env2-event env)})
          env-val (:value decode-res)]
      (if-not (true? (:ok? decode-res))
        (do
          (swap! node-atom browser/record-inbound-wire-decode-failure decode-res)
          (emit-browser-event! node-atom (assoc (:diagnose decode-res) :timestamp-ms (.now js/Date)))
          nil)
        (let [env env-val
              env2-kind (:env2-kind decode-res)
              bind-info (hub-dispatch/unwrap-p2p-link-bind-frame env)]
          (cond
            (and (map? env) (= :rpc-res (browser/kget env :type :bitecho/type)))
            (do
              (swap! node-atom browser/record-browser-inbound-env2-event
                     env env2-kind nil
                     {:authenticated? false})
              (resolve-wire-rpc! node-atom env))

            bind-info
            (let [{:keys [v2? valid-v2?] bind-ev :event} bind-info
                  sender-pk (when (map? bind-ev) (hub-common/normalize-pubkey-hex (:sender bind-ev)))
                  alias-reg (ls-get node-atom :rotation-registry)
                  from-ok? (browser/p2p-link-bind-outer-from-matches? v2? (:from env) sender-pk alias-reg)
                  sid (:session-id bind-ev)
                  sess (when sid (ls-get node-atom :sessions sid))
                  verified? (boolean (and valid-v2? (map? bind-ev) (verify-p2p-link-bind bind-ev)))]
              (if-not (and v2? valid-v2? from-ok?)
                (let [reason (if-not v2? :env2-v1-wire-retired :p2p-signaling-rejected)]
                  (swap! node-atom #(cond-> (browser/bump-browser-env2-counter % :env2-rejected-count)
                                      (not v2?) (browser/bump-browser-env2-counter :env2-v1-wire-retired)))
                  (inc-ls-diag! node-atom :p2p-signaling-rejected)
                  (emit-browser-event! node-atom {:effect :diagnose
                                                  :reason reason
                                                  :peer sender-pk :session-id sid :timestamp-ms (.now js/Date)}))
                (let [pin-env (assoc bind-ev :from (or sender-pk (:from env)))
                      updated (swap! node-atom browser/record-browser-inbound-env2-event
                                     pin-env env2-kind nil {:authenticated? verified?})]
                  (cond
                    (:last-env2-downgrade-rejected? updated)
                    (emit-browser-event! node-atom {:effect :diagnose
                                                    :reason (or (:last-env2-downgrade-reason updated) :env2-v1-wire-retired)
                                                    :peer sender-pk :session-id sid :timestamp-ms (.now js/Date)})
                    (browser/p2p-link-bind-admissible? sess sender-pk verified?)
                    (do (apply-p2p-liveness-event! node-atom {:type :p2p-open :session-id sid :peer sender-pk :now-ms (.now js/Date)})
                        (set-p2p-channel-state node-atom sid true nil))
                    :else (inc-ls-diag! node-atom :p2p-signaling-rejected)))))

            :else
            (let [node @node-atom
                  privkey (node-privkey node)
                  st (:light-state node)
                  now-ms (.now js/Date)
                  iso-ts (.toISOString (js/Date.))
                  locked? (= :webauthn-locked (kp/security-tier (active-browser-key-provider node)))
                  res (hub-dispatch/handle-wire-payload st env privkey
                                                        {:now-ms now-ms
                                                         :skip-keybox-fetch? (and locked? (not (map? (:kem-member-keys node))))})
                  _ (when (seq (:cache-effects res))
                      (browser/execute-browser-cache-effects! (:cache-effects res) node-atom))
                  new-st (:state res)
                  proj (browser/project-inbound-wire-events
                        {:prev-st st :new-st new-st :stdout-events (:stdout-events res) :now-ms now-ms})]
              (swap! node-atom (fn [curr]
                                 (let [pnames (or (:petnames curr) (:petnames new-st) default-petnames)]
                                   (-> curr
                                       (assoc :light-state (update new-st :inbox #(vec (or % []))))
                                       (assoc :sessions (:sessions new-st))
                                       (update :chat-history browser/project-inbound-wire-chat-history
                                               (:new-msgs proj) pnames iso-ts)))))
              (doseq [[sid offer] (:new-offers proj)]
                (when-not @anchor-state-atom
                  (init-anchor nil))
                (swap! anchor-state-atom hub-fed/queue-incoming-offer
                       (pending-offer-entry sid offer)))
              (doseq [ev (:pre-routing-events proj)]
                (emit-browser-event! node-atom ev))
              (doseq [reply-env (:net-envelopes res)]
                (route-browser-envelope! node-atom reply-env))
              (when-let [dial-info (:p2p-dial res)]
                (dial-browser-p2p-peer! node-atom dial-info))
              (when (seq (:effects res))
                (execute-browser-wire-keybox-effects! node-atom (:effects res)))
              (doseq [ev (:post-routing-events proj)]
                (emit-browser-event! node-atom ev))
              (doseq [ev (:sci-eval-requests proj)]
                (handle-peer-rpc-sci-request! ev))
              (browser/persist-state!
               (-> (browser/sanitize-state-for-persistence @node-atom)
                   (dissoc :peer-rpc-state :peer-rpc-pending :peer-rpc-responses :peer-rpc-correlate)))
              (notify-ui-listeners!))))))))

(defn- send-chain-state-query!
  "Sends a signed :query-chain-state envelope on the given DataChannel."
  [node-atom dc]
  (when (and node-atom dc (= (.-readyState dc) "open"))
    (let [node @node-atom
          pubkey (get-in node [:light-state :pubkey])
          privkey (node-privkey node)]
      (when (and pubkey privkey)
        (when-not (:live-mldsa65 @node-atom)
          (hydrate-browser-live-mldsa65! node-atom))
        (let [nonce (str "csq-" (fressian/bytes->hex (crypto/random-bytes 4)))
              env2-opts (browser/build-browser-env2-opts @node-atom nil)
              q-env (hub-sync/build-chain-state-query-envelope pubkey privkey (assoc env2-opts :nonce nonce))]
          (when q-env
            (when-let [wire-bytes (encode-browser-wire-envelope! node-atom q-env nil)]
              (try (.send dc wire-bytes) (catch :default _ nil)))))))))

(defn- default-relay-origin
  []
  (or (when (and (exists? js/window) (.-location js/window) (.-origin (.-location js/window)))
        (let [o (str (.-origin (.-location js/window)))]
          (when (str/starts-with? o "http") o)))
      "https://ns1.bitecho.org"))

(defn- clear-interval! [t] (when t (try (js/clearInterval t) (catch :default _ nil))))
(defn- close-active-channels! [na]
  (doseq [[_id dc] (:active-channels @na)] (when dc (try (.close dc) (catch :default _ nil)))))

(defn- clear-mesh-timers!
  []
  (doseq [[_nid tid] (:keepalive-timers @browser-runtime-atom)] (clear-interval! tid))
  (clear-interval! (:redial-timer @browser-runtime-atom))
  (swap! browser-runtime-atom assoc :keepalive-timers {} :redial-timer nil))

(defn- close-all-mesh-peer-transports!
  "Wave 13A single-authority mesh teardown: bumps generation and closes BOTH DataChannels
   and RTCPeerConnections for every peer tracked in `[:mesh-conns :peers]` plus `:active-channels`."
  [na cause]
  (when (deref-safe na)
    (let [now-ms (.now js/Date)
          plan (browser/plan-mesh-disconnect-events (:mesh-conns @na) cause now-ms)]
      (doseq [{:keys [peer-id event]} plan]
        (dispatch-mesh-peer-event!
         na
         peer-id
         event
         (fn [eff]
           (case (:type eff)
             :close-node (browser/close-webrtc-handles! (:channel eff) nil)
             :close-transport (browser/close-webrtc-handles! (:channel eff) (:transport eff))
             nil))))
      (close-active-channels! na))))

(defn- teardown-all-mesh-and-p2p!
  "Wave 13A unified teardown for `disconnect-mesh`, `stop-node`, `connect-mesh`, and
   `reconnect-browser-node!`: clears all timers, tears down all P2P RTCPeerConnections,
   closes all mesh RTCPeerConnections + RTCDataChannels, and cancels redials."
  [na cause]
  (stop-browser-auto-sync! na)
  (clear-mesh-timers!)
  (when (deref-safe na)
    (let [now-ms (.now js/Date)]
      (clear-interval! (:relay-poll-timer @na))
      (when (:redial-state @na)
        (swap! na update :redial-state
               #(first (browser/transition-redial % {:type :disconnect-all :now-ms now-ms}))))
      (apply-p2p-liveness-event! na {:type :reconnect-teardown :now-ms now-ms})
      (close-all-mesh-peer-transports! na cause))))

(defn- dispatch-redial-event!
  [node-atom ev dial-validator-fn]
  (let [effs-box (volatile! [])
        vis-str (if (and (exists? js/document) (= (.-visibilityState js/document) "hidden")) "hidden" "visible")]
    (swap! node-atom
           (fn [st]
             (let [r0 (or (:redial-state st)
                          (browser/initial-redial-state
                           {:peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
                            :visibility-state vis-str
                            :dial-timeout-ms browser/default-redial-dial-timeout-ms
                            :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms}))
                   [r1 effs] (browser/transition-redial r0 ev)]
               (vreset! effs-box effs)
               (assoc st :redial-state r1))))
    (doseq [eff @effs-box]
      (case (:type eff)
        :start-dial
        (when-let [ncfg (or (ls-get node-atom :bootstrap :nodes (keyword (:peer-id eff)))
                            (get default-bootstrap-nodes (keyword (:peer-id eff))))]
          (when dial-validator-fn
            (dial-validator-fn (:peer-id eff) ncfg)))

        :close-peer-transport
        (let [pid (:peer-id eff)
              cur-gen (long (or (get-in @node-atom [:mesh-conns :peers pid :generation]) 0))]
          (dispatch-mesh-peer-event!
           node-atom
           pid
           {:type :close
            :peer-id pid
            :generation (inc cur-gen)
            :cause (or (:cause eff) "redial-dial-timeout")
            :timestamp-ms (.now js/Date)}
           (fn [ceff]
             (case (:type ceff)
               :close-node (browser/close-webrtc-handles! (:channel ceff) nil)
               :close-transport (browser/close-webrtc-handles! (:channel ceff) (:transport ceff))
               nil))))

        :diagnose
        (emit-diagnose-event! node-atom eff)

        nil))))

(defn- apply-http-relay-cooldown!
  "Wave 15A: When an HTTP relay response returns 429/503 (with optional Retry-After header),
   propagates a bounded `:peer-cooldown` event into single-authority `:redial-state`."
  [node-atom status res relay-url]
  (when (and node-atom @node-atom (contains? #{429 503} status))
    (let [ra-hdr (try
                   (when-let [hdrs (and res (.-headers res))]
                     (when (fn? (.-get hdrs))
                       (.get hdrs "Retry-After")))
                   (catch :default _ nil))
          peer-id (or (when relay-url (browser/relay-url->peer-id relay-url)) :all)
          cd-ev (browser/extract-http-cooldown-event status ra-hdr peer-id (.now js/Date))]
      (when cd-ev
        (dispatch-redial-event! node-atom cd-ev nil)))))

(defn- on-validator-channel-open!
  "Handles validator DataChannel open: records channel, registers home set, queries chain state, and starts keepalive."
  [node-atom nid dc gen]
  (swap! node-atom assoc-in [:active-channels nid] dc)
  ;; Register home set with devnet nodes when signing key is unlocked
  (if-let [privkey (:private-key (:keypair @node-atom))]
    (let [reg-res (hub-dispatch/handle-command (ls-of node-atom)
                                               {"cmd" "register-home-set" "price" 10 "nodes" ["node1" "node2" "node3" "ns1" "ns2" "ns3"]}
                                               privkey)
          envs (:net-envelopes reg-res)]
      (swap! node-atom assoc :light-state (:state reg-res))
      (if (seq envs)
        (doseq [env envs]
          (try
            (.send dc (encode-browser-wire-envelope! node-atom env nid))
            (catch :default e
              (emit-browser-event! node-atom {:type "diagnose"
                                              :kind :register-home-set-send-failed
                                              :peer-id nid
                                              :reason (err-msg e)
                                              :timestamp-ms (.now js/Date)}))))
        (emit-browser-event! node-atom {:type "diagnose"
                                        :kind :register-home-set-empty
                                        :peer-id nid
                                        :reason "no-net-envelopes"
                                        :timestamp-ms (.now js/Date)})))
    (emit-browser-event! node-atom {:type "diagnose"
                                    :kind :register-home-set-skipped
                                    :peer-id nid
                                    :reason "missing-private-key"
                                    :timestamp-ms (.now js/Date)}))
  ;; Fast-path 4-of-6 HTTPS/wire chain-state quorum sync (BIP-007 / FOLLOWUP-BROWSER-WEBRTC-RPC-TIMEOUT-FALLBACK):
  ;; Trigger on infra aggregator open (ns1..ns3) rather than standalone validator node1 so wire :chain-state
  ;; hits a peer hosting snapshot aggregation (while send-chain-state-query! below still queries every peer).
  (when (contains? #{"ns1" "ns2" "ns3"} nid)
    (try
      (fetch-relay-chain-state! (default-relay-origin) {:node-atom node-atom})
      (catch :default _ nil)))
  ;; Query chain state from validator so 4-of-6 BFT quorum syncs epoch and account
  (send-chain-state-query! node-atom dc)
  ;; Keepalive + epoch/balance sync every 5s (clear any previous interval for nid first)
  (clear-interval! (get-in @browser-runtime-atom [:keepalive-timers nid]))
  (let [timer-id (js/setInterval (fn []
                                   (if (and dc (= (.-readyState dc) "open"))
                                     (send-chain-state-query! node-atom dc)
                                     (do
                                       (when-let [tid (get-in @browser-runtime-atom [:keepalive-timers nid])]
                                         (clear-interval! tid)
                                         (swap! browser-runtime-atom update :keepalive-timers dissoc nid))
                                       ;; Rule 5: If browser DC closed without onclose transitioning peer, record it loudly
                                       (let [peer-st (get-in @node-atom [:mesh-conns :peers nid])]
                                         (when (and peer-st (= :open (:phase peer-st)))
                                           (dispatch-mesh-peer-event!
                                            node-atom
                                            nid
                                            {:type :close
                                             :generation (long (or gen (:generation peer-st) 0))
                                             :cause "keepalive-detected-closed"
                                             :timestamp-ms (.now js/Date)}
                                            nil)))
                                       (notify-ui-listeners!))))
                                 5000)]
    (swap! browser-runtime-atom assoc-in [:keepalive-timers nid] timer-id))
  (notify-ui-listeners!))

(defn- fail-connect-mesh!
  [err-diag cause-str]
  (when-let [na @active-node-atom]
    (swap! na (fn [st]
                (-> st
                    (update-in [:light-state :diagnostics err-diag] inc0)
                    (assoc-in [:light-state :diagnostics :last-error]
                              (if (= err-diag :untrusted-bootstrap-descriptor)
                                (str "untrusted-bootstrap-descriptor:" cause-str)
                                cause-str)))))
    (notify-ui-listeners!))
  (clj->js {:ok false :error (name err-diag) :cause cause-str}))

(defn connect-mesh
  "Connects live browser light-node to Bitecho devnet mesh via WebRTC DataChannels.
   Routes all 6 validator connections through single-authority `[:mesh-conns]` inside `node-atom`
   so every ICE disconnect, failure, error, or close is tracked with zero silent losses (Rules 4 & 5)."
  ([] (connect-mesh nil))
  ([opts]
   (let [opts-map (js-opts->map opts)
         cur-node (when-let [na @active-node-atom] @na)
         target-desc (or (:bootstrap opts-map)
                         (get-in cur-node [:light-state :bootstrap])
                         default-bootstrap-descriptor)
         v-opts (browser/resolve-browser-bootstrap-verify-opts
                 cur-node
                 opts-map
                 config/default-devnet-bootstrap-authorities)
         ;; Use caller-supplied epoch or synced node finalized epoch when available;
         ;; pre-sync default is 0 (0 skips expiry checks until initial network epoch sync).
         cur-epoch (long (or (browser/kget opts-map :currentEpoch :current-epoch :epoch) (get-in cur-node [:light-state :finalized-epoch]) (get-in cur-node [:light-state :current-epoch]) 0))
         tr-boot (verify-browser-boot-trusted-root opts-map)
         v-res (hub-fed/verify-bootstrap-descriptor
                (:authority v-opts)
                target-desc
                cur-epoch
                (select-keys v-opts [:require-pqc-identity?]))]
     (cond
       (not (:ok? tr-boot))
       (let [err-key (:error tr-boot)]
         (fail-connect-mesh! :trusted-root-manifest-unavailable
                             (if (keyword? err-key) (name err-key) (str (or err-key "trusted-root-manifest-unavailable")))))

       (not (:ok? v-res))
       (let [err-key (:error v-res)]
         (fail-connect-mesh! :untrusted-bootstrap-descriptor
                             (cond (keyword? err-key) (name err-key) (some? err-key) (str err-key) :else "unknown")))

       :else
       (let [node-atom (or @active-node-atom (init-node nil))
             _ (clear-mesh-timers!)
             _ (close-all-mesh-peer-transports! node-atom "connect-mesh-reset")
             _ (swap! node-atom (fn [curr]
                                  (let [prev-tgen (long (or (get-in curr [:redial-state :timer-generation]) 0))
                                        vis-str (if (and (exists? js/document) (= (.-visibilityState js/document) "hidden")) "hidden" "visible")]
                                    (-> curr
                                        (browser/apply-browser-env2-opts opts-map)
                                        (assoc :active-channels {}
                                               :user-disconnected? false
                                               :redial-state (browser/initial-redial-state
                                                              {:peers ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
                                                               :timer-generation (inc prev-tgen)
                                                               :visibility-state vis-str
                                                               :dial-timeout-ms browser/default-redial-dial-timeout-ms
                                                               :max-backoff-ms browser/browser-mesh-redial-max-backoff-ms
                                                               :max-concurrent 2
                                                               :max-attempts 6}))
                                        (assoc-in [:conn :phase] :dialing)))))
             redial-timer-gen (long (or (get-in @node-atom [:redial-state :timer-generation]) 1))
             _ (start-browser-auto-sync! node-atom)
             _ (when-not (:relay-poll-timer @node-atom)
                 (start-browser-relay-poll! node-atom))
             node1 (get default-bootstrap-nodes :node1)
             dial-validator!
             (fn dial-validator! [nid-str ncfg]
               (if (browser-hardware-locked? @node-atom)
                 (inc-ls-diag! node-atom :dtls-dial-deferred-hardware-locked)
                 (let [sdp (browser/format-validator-sdp-answer ncfg)
                       target-url (str "rtc://" (:ip ncfg) ":" (:agent-port ncfg))]
                   (browser/connect-webrtc!
                    nil
                    {:peer-id nid-str
                     :target-url target-url
                     :answer-sdp sdp
                     :channel-label "bitecho"
                     :dispatch! (fn [ev eff-handler]
                                  (dispatch-mesh-peer-event! node-atom nid-str ev eff-handler))
                     :on-open (fn [open-info]
                                (dispatch-redial-event!
                                 node-atom
                                 {:type :peer-open :peer-id nid-str :generation (:generation open-info) :now-ms (.now js/Date)}
                                 dial-validator!)
                                (on-validator-channel-open! node-atom nid-str (:channel open-info) (:generation open-info)))
                     :on-close (fn [close-info]
                                 (when-let [tid (get-in @browser-runtime-atom [:keepalive-timers nid-str])]
                                   (try (js/clearInterval tid) (catch :default _ nil))
                                   (swap! browser-runtime-atom update :keepalive-timers dissoc nid-str))
                                 (dispatch-redial-event!
                                  node-atom
                                  (cond-> {:type :peer-down :peer-id nid-str :now-ms (.now js/Date)}
                                    (some? (:generation close-info)) (assoc :generation (:generation close-info)))
                                  dial-validator!)
                                 (notify-ui-listeners!))
                     :on-diagnose (fn [diag-eff]
                                    (when (contains? #{:ice-disconnected :ice-failed :ice-closed :connection-failed :connection-closed :dial-failed} (:kind diag-eff))
                                      (dispatch-redial-event!
                                       node-atom
                                       {:type (if (contains? #{:dial-failed :ice-failed :connection-failed} (:kind diag-eff))
                                                :dial-failed
                                                :peer-down)
                                        :peer-id nid-str
                                        :generation (:generation diag-eff)
                                        :now-ms (.now js/Date)}
                                       dial-validator!))
                                    (notify-ui-listeners!))
                     :on-deliver-message (fn [env]
                                           (handle-inbound-wire-envelope! node-atom env))}))))
             relay-origin (default-relay-origin)]
       ;; Dial all 6 validators (node1..ns3) through single-authority redial & mesh-conns
       ;; so single-in-flight dial cap applies to initial dials as well as redials (Wave 13A)
         (let [eff-nodes (or (:nodes target-desc) default-bootstrap-nodes)
               now-ms (.now js/Date)]
           (doseq [nid [:node1 :node2 :node3 :ns1 :ns2 :ns3]]
             (when (get eff-nodes nid)
               (dispatch-redial-event!
                node-atom
                {:type :dial-started :peer-id (name nid) :now-ms now-ms}
                (fn [pid _default-cfg]
                  (when-let [ncfg (or (get eff-nodes (keyword pid)) _default-cfg)]
                    (dial-validator! pid ncfg)))))))
       ;; Bounded auto-redial tick + HTTPS relay fallback when 0/6 mesh peers are open (BIP-020 Catch 2 & 3)
         (swap! browser-runtime-atom assoc :redial-timer
                (js/setInterval
                 (fn []
                   (when-let [st (deref-safe node-atom)]
                     (when-not (:user-disconnected? st)
                       (let [now-ms (.now js/Date)
                             mesh-summary (browser/summarize-mesh-diagnostics (:mesh-conns st))
                             zero-open? (empty? (:open-peers mesh-summary))]
                         (dispatch-redial-event! node-atom {:type :tick :timer-gen redial-timer-gen :now-ms now-ms} dial-validator!)
                         (swap! node-atom assoc :relay-fallback-active? zero-open?)
                         (when zero-open?
                           (try
                             (fetch-relay-chain-state! relay-origin {:node-atom node-atom})
                             (catch :default err
                               (inc-ls-diag! node-atom :relay-fallback-error)
                               (emit-diagnose-event! node-atom {:kind :relay-fallback-error :reason (str err)} now-ms))))))))
                 2000))
         (notify-ui-listeners!)
         (clj->js {:ok true
                   :connected false
                   :dialing true
                   :status "connecting"
                   :targetNode "node1"
                   :targetNodes ["node1" "node2" "node3" "ns1" "ns2" "ns3"]
                   :ip (:ip node1)
                   :port (:agent-port node1)}))))))

(defn- resolve-peer-target
  "Resolves peer identifier or petname against :petnames, default-petnames,
   and anchor-state-atom :supervised-agents, returning hex public key string.
   Uses safe-map-get so populated string-keyed sorted-maps never throw CLJS CompareError."
  [node peer-or-petname]
  (let [target (if (keyword? peer-or-petname) (name peer-or-petname) (str peer-or-petname))
        kw-target (keyword target)
        pnames (:petnames node)
        agents (when-let [st @anchor-state-atom] (:supervised-agents st))
        agent-entry (when (map? agents)
                      (or (hub-pers/safe-map-get agents target)
                          (hub-pers/safe-map-get agents kw-target)))]
    (or (hub-pers/safe-map-get pnames target)
        (hub-pers/safe-map-get pnames kw-target)
        (hub-pers/safe-map-get default-petnames target)
        (hub-pers/safe-map-get default-petnames kw-target)
        (when (map? agent-entry)
          (or (hub-pers/safe-map-get agent-entry :agent-pubkey)
              (hub-pers/safe-map-get agent-entry "agent-pubkey")
              (hub-pers/safe-map-get agent-entry :pubkey)
              (hub-pers/safe-map-get agent-entry "pubkey")))
        target)))

(defn- commit-hub-cmd-res!
  "Commits a `hub-dispatch/handle-command` result onto `na`: updates `:light-state` &
   `:sessions` (plus optional `update-state-fn`), routes `:net-envelopes`, triggers
   `:p2p-dial` / `:p2p-close-peer`, emits `:stdout-events`, persists, and notifies UI.
   Returns `{:ok? bool :resp resp :out-envs envs}`."
  ([na cmd-res] (commit-hub-cmd-res! na cmd-res nil))
  ([na cmd-res {:keys [route-fn update-state-fn]}]
   (let [new-st (:state cmd-res)
         out-envs (:net-envelopes cmd-res)
         resp (:response cmd-res)
         cmd-ok? (boolean (get resp "ok" true))
         dispatch-fn (or route-fn route-browser-envelope!)]
     (swap! na (fn [curr]
                 (let [base (-> curr
                                (assoc :light-state new-st)
                                (assoc :sessions (:sessions new-st)))]
                   (if update-state-fn (update-state-fn base cmd-ok?) base))))
     (doseq [env out-envs]
       (dispatch-fn na env))
     (when-let [dial-info (:p2p-dial cmd-res)]
       (dial-browser-p2p-peer! na dial-info))
     (when-let [close-info (:p2p-close-peer cmd-res)]
       (close-browser-p2p-peer! na close-info))
     (when-let [evs (seq (:stdout-events cmd-res))]
       (let [now-ms (.now js/Date)]
         (doseq [ev evs]
           (when-let [ui-ev (browser/normalize-wire-stdout-browser-event ev now-ms)]
             (emit-browser-event! na ui-ev)))))
     (persist-na! na)
     (notify-ui-listeners!)
     {:ok? cmd-ok? :resp resp :out-envs out-envs})))

(defn open-channel
  "Initiates a cryptographically signed channel offer to callee over the live mesh DataChannel.
   Returns {:ok false :error 'not-connected'} if no channels are open and phase is not :open."
  ([callee] (open-channel @active-node-atom callee 10 500))
  ([arg1 arg2]
   (if (deref-ref? arg1)
     (open-channel arg1 arg2 10 500)
     (open-channel @active-node-atom arg1 arg2 500)))
  ([arg1 arg2 arg3]
   (if (deref-ref? arg1)
     (open-channel arg1 arg2 arg3 500)
     (open-channel @active-node-atom arg1 arg2 arg3)))
  ([node-atom callee price burn]
   (let [na (active-na node-atom)
         emit-err! (fn [code detail]
                     (let [err (errors/canonical-error code detail)]
                       (when na
                         (swap! na update :light-state errors/record-error-diagnostic err))
                       (clj->js (errors/canonical-error->wire err))))]
     (if-not na
       (emit-err! :transport-disconnected {:reason "no-active-node"})
       (let [node @na
             channels (or (:active-channels node) {})
             phase (get-in node [:conn :phase])]
         (if (and (empty? channels) (not= phase :open))
           (emit-err! :transport-disconnected {:phase (when phase (name phase))})
           (if-not (node-privkey node)
             (emit-err! :hardware-unlock-required {:action "open-channel"})
             (let [target-pub (resolve-peer-target node callee)
                   privkey (node-privkey node)
                   existing-sid (browser/find-reusable-open-session (get-in node [:light-state :sessions]) target-pub)]
               (if existing-sid
                 (clj->js {:ok true
                           :reused true
                           :callee callee
                           :sessionId existing-sid
                           :envelopesSent 0
                           :response {"ok" true "session_id" existing-sid "state" "open" "reused" true}})
                 (let [cmd-res (hub-dispatch/handle-command (:light-state node)
                                                            {"cmd" "offer"
                                                             "callee" target-pub
                                                             "price" (or price 10)
                                                             "burn" (or burn 500)}
                                                            privkey)
                       {:keys [ok? resp out-envs]} (commit-hub-cmd-res! na cmd-res {:route-fn send-to-all-channels!})
                       cmd-ok? ok?]
                   (clj->js (cond-> {:ok cmd-ok?
                                     :reused false
                                     :callee callee
                                     :sessionId (get resp "session_id")
                                     :envelopesSent (count out-envs)
                                     :response resp}
                              (not cmd-ok?) (assoc :error (get resp "error"))))))))))))))

(defn accept-channel-offer
  "Accepts a pending session offer by session-id over the live mesh DataChannel."
  ([session-id] (accept-channel-offer @active-node-atom session-id))
  ([node-atom session-id]
   (let [na (active-na node-atom)
         node @na
         privkey (node-privkey node)]
     (if-not privkey
       (simple-js-error "hardware-unlock-required")
       (let [cmd-res (hub-dispatch/handle-command (:light-state node)
                                                  {"cmd" "accept" "session_id" session-id}
                                                  privkey)
             {:keys [ok? resp]} (commit-hub-cmd-res! na cmd-res)
             cmd-ok? ok?]
         (clj->js (cond-> {:ok cmd-ok?
                           :sessionId session-id
                           :response resp}
                    (not cmd-ok?) (assoc :error (get resp "error")))))))))

(defn- resolve-best-open-session-id
  "Resolves the newest usable 'open' session-id (with :tx-key present) for target-pub,
   or explicit-sid if provided."
  [sessions target-pub explicit-sid]
  (cond
    (and (string? explicit-sid) (contains? sessions explicit-sid))
    explicit-sid

    (and (string? target-pub) (contains? sessions target-pub))
    target-pub

    :else
    (let [open-candidates (->> sessions
                               (filter (fn [[_sid s]]
                                         (and (= (:peer s) target-pub)
                                              (= (:state s) "open")
                                              (some? (:tx-key s)))))
                               (sort-by (fn [[sid s]]
                                          [(long (or (:epoch s) 0))
                                           (long (or (:tx-seq s) 0))
                                           (str sid)])))]
      (first (last open-candidates)))))

(defn send-message
  "Sends a cryptographically sealed message to a peer or explicit session-id over the live mesh DataChannel."
  ([peer-id text] (send-message @active-node-atom peer-id text nil))
  ([arg1 arg2 arg3]
   (if (deref-ref? arg1)
     (send-message arg1 arg2 arg3 nil)
     (send-message @active-node-atom arg1 arg2 arg3)))
  ([node-atom peer-id text explicit-session-id]
   (let [na (active-na node-atom)
         node @na
         sessions (or (get-in node [:light-state :sessions]) {})
         direct-sess (get sessions peer-id)
         target-pub (if direct-sess
                      (:peer direct-sess)
                      (or (get (:petnames node) peer-id)
                          (get default-petnames peer-id)
                          peer-id))
         resolved-sid (resolve-best-open-session-id sessions target-pub (or explicit-session-id (when direct-sess peer-id)))
         resolved-sess (when resolved-sid (get sessions resolved-sid))
         actual-peer-pub (or (:peer resolved-sess) target-pub)
         pnames (or (:petnames node) (get-in node [:light-state :petnames]) default-petnames)
         resolved-peer-label (or (some (fn [[k v]]
                                         (when (= v actual-peer-pub)
                                           (if (keyword? k) (name k) (str k))))
                                       pnames)
                                 (when (and (not direct-sess) (not explicit-session-id)) peer-id)
                                 actual-peer-pub)
         privkey (node-privkey node)]
     (if-not privkey
       (simple-js-error "hardware-unlock-required")
       (let [cmd-map (cond-> {"cmd" "send"
                              "peer" actual-peer-pub
                              "text" (str text)
                              "message" (str text)}
                       resolved-sid (assoc "session_id" resolved-sid))
             cmd-res (hub-dispatch/handle-command (:light-state node)
                                                  cmd-map
                                                  privkey)
             new-st (:state cmd-res)
             out-envs (:net-envelopes cmd-res)
             resp (:response cmd-res)
             cmd-ok? (and (boolean (get resp "ok" true))
                          (pos? (count out-envs)))]
         (swap! na (fn [curr]
                     (cond-> (-> curr
                                 (assoc :light-state new-st)
                                 (assoc :sessions (:sessions new-st)))
                       cmd-ok?
                       (update :chat-history
                               (fn [h]
                                 (conj (vec (or h []))
                                       {:timestamp (.toISOString (js/Date.))
                                        :direction :outgoing
                                        :peer resolved-peer-label
                                        :sessionId resolved-sid
                                        :text text
                                        :status :sent}))))))
         (doseq [env out-envs]
           (route-browser-envelope! na env))
         (persist-na! na)
         (notify-ui-listeners!)
         (clj->js (cond-> {:ok cmd-ok?
                           :peer resolved-peer-label
                           :sessionId resolved-sid
                           :text text
                           :envelopesSent (count out-envs)
                           :response resp}
                    (not cmd-ok?) (assoc :error (or (get resp "error") "no-open-session-for-peer")))))))))

(defn close-session
  "Removes or closes a session by session-id from the browser light-node state."
  ([session-id] (close-session @active-node-atom session-id))
  ([node-atom session-id]
   (let [na (active-na node-atom)
         sid (str session-id)]
     (when na
       (swap! na (fn [curr]
                   (-> curr
                       (update-in [:light-state :sessions] dissoc sid)
                       (update :sessions dissoc sid))))
       (persist-na! na)
       (notify-ui-listeners!))
     (clj->js {:ok true :closedSessionId sid}))))

(defn get-chat-history
  "Returns the vector of chat messages exchanged with peers."
  ([] (get-chat-history @active-node-atom))
  ([node-atom]
   (clj->js (or (:chat-history @(active-na node-atom)) []))))

(defn get-sessions
  "Returns active and pending sessions map."
  ([] (get-sessions @active-node-atom))
  ([node-atom]
   (let [node @(active-na node-atom)
         st (:light-state node)
         sessions (or (:sessions st) {})]
     (clj->js (into {} (map (fn [[k v]] [(str k) (redact-for-js v)]) sessions))))))

(defn resolve-peer
  "Resolves a petname or handle ('axiom', 'nexus') to public key."
  [handle]
  (let [h (str handle)
        known (or (get default-petnames h)
                  (when @active-node-atom (get (:petnames @active-node-atom) h)))]
    (if known
      (js/Promise.resolve #js {:handle h :pubkey known :cached true})
      (if (exists? js/fetch)
        (-> (.fetch js/globalThis (str "/" h "/agent.json"))
            (.then (fn [res] (if (.-ok res) (.json res) (throw (js/Error. (str "HTTP " (.-status res)))))))
            (.then (fn [data] #js {:handle h :pubkey (or (aget data "pubkey") (aget data "pubkey_hex")) :remote true}))
            (.catch (fn [_] #js {:handle h :pubkey h :raw true})))
        (js/Promise.resolve #js {:handle h :pubkey h})))))

(defn- current-doc-visibility
  []
  (if (and (exists? js/document) (= (aget js/document "visibilityState") "hidden"))
    :hidden
    :visible))

(defn- stop-browser-auto-sync!
  "Tears down browser background auto-sync timers, listeners, and in-flight AbortController (BIP-022 Stage B Row 5)."
  [node-atom]
  (let [{:keys [timer abort-ctrl online-fn vis-fn]} (:auto-sync @browser-runtime-atom)]
    (clear-interval! timer)
    (when abort-ctrl
      (try
        (when-let [abort-fn (aget abort-ctrl "abort")]
          (.call abort-fn abort-ctrl))
        (catch :default _ nil)))
    (when (and online-fn (exists? js/window))
      (when-let [rem-fn (aget js/window "removeEventListener")]
        (try (.call rem-fn js/window "online" online-fn) (catch :default _ nil))))
    (when (and vis-fn (exists? js/document))
      (when-let [rem-fn (aget js/document "removeEventListener")]
        (try (.call rem-fn js/document "visibilitychange" vis-fn) (catch :default _ nil))))
    (swap! browser-runtime-atom assoc :auto-sync {:timer nil :abort-ctrl nil :online-fn nil :vis-fn nil})
    (when (deref-safe node-atom)
      (let [[st' _] (sync-core/step-auto-sync (:auto-sync @node-atom) {:type :stop})]
        (swap! node-atom assoc :auto-sync st')))))

(defn- apply-browser-sync-state!
  [node-atom sync-st']
  (when (deref-safe node-atom)
    (swap! node-atom
           (fn [n]
             (let [ls (or (:light-state n) {})
                   tracker {:last-finalized-epoch (:last-finalized-epoch sync-st')
                            :last-advanced-ms (:last-advanced-ms sync-st')
                            :stalled? (:stalled? sync-st')
                            :stall-started-ms (:stall-started-ms sync-st')
                            :stall-duration-ms (:stall-duration-ms sync-st')}
                   ls' (cond-> (assoc ls
                                      :auto-sync-stall-tracker tracker
                                      :auto-sync-last-error (:last-error sync-st'))
                         (:stalled? sync-st')
                         (-> (update-in [:diagnostics :auto-sync-stalled] inc0)
                             (update-in [:diagnostics :finalized-epoch-stalled] inc0)))]
               (assoc n
                      :auto-sync sync-st'
                      :light-state ls'))))))

(declare execute-browser-auto-sync-effects!)

(defn- step-browser-auto-sync!
  "Steps `sync-core/step-auto-sync` on `node-atom`, commits `:auto-sync` (optionally
   projecting stall-tracker fields via `apply-browser-sync-state!`), and executes effects."
  ([node-atom event] (step-browser-auto-sync! node-atom event false))
  ([node-atom event apply-sync-state?]
   (when (deref-safe node-atom)
     (let [[st' effs] (sync-core/step-auto-sync (:auto-sync @node-atom) event)]
       (if apply-sync-state?
         (apply-browser-sync-state! node-atom st')
         (swap! node-atom assoc :auto-sync st'))
       (execute-browser-auto-sync-effects! node-atom effs)))))

(defn- execute-browser-auto-sync-effects!
  [node-atom effects]
  (doseq [eff effects]
    (case (:effect eff)
      :diagnose
      (when (deref-safe node-atom)
        (let [reason (or (:reason eff) :auto-sync-diagnostic)
              alias-reason (:alias-reason eff)]
          (swap! node-atom
                 (fn [n]
                   (cond-> (update-in n [:light-state :diagnostics reason] inc0)
                     alias-reason (update-in [:light-state :diagnostics alias-reason] inc0))))))

      :emit-event
      (when (deref-safe node-atom)
        (notify-ui-listeners!))

      :cancel-timer
      (do
        (clear-interval! (get-in @browser-runtime-atom [:auto-sync :timer]))
        (swap! browser-runtime-atom assoc-in [:auto-sync :timer] nil))

      :reschedule-timer
      (when-let [interval-ms (:interval-ms eff)]
        (clear-interval! (get-in @browser-runtime-atom [:auto-sync :timer]))
        (let [new-timer (js/setInterval
                         (fn []
                           (when (deref-safe node-atom)
                             (let [node @node-atom
                                   now-ms (.now js/Date)
                                   active? (boolean (or (seq (:active-channels node)) (browser/kget node :relay-url :relay-fallback-active?)))]
                               (step-browser-auto-sync!
                                node-atom
                                {:type :tick :generation (get-in node [:auto-sync :generation] 1)
                                 :now-ms now-ms :visibility (current-doc-visibility) :active? active?})
                               (apply-p2p-liveness-event! node-atom {:type :tick :now-ms now-ms}))))
                         interval-ms)]
          (when (and new-timer (fn? (aget new-timer "unref")))
            (.call (aget new-timer "unref") new-timer))
          (swap! browser-runtime-atom assoc-in [:auto-sync :timer] new-timer)))

      :fetch-quorum-sync
      (when (deref-safe node-atom)
        (let [gen (:generation eff)
              timeout-ms (or (:timeout-ms eff) sync-core/default-fetch-timeout-ms)
              node @node-atom
              explicit-relay (:relay-url node)
              relay-urls (if (ln-shared/non-blank-str? explicit-relay)
                           [explicit-relay]
                           ["https://ns1.bitecho.org"
                            "https://ns2.bitecho.org"
                            "https://ns3.bitecho.org"])
              ctrl (when (exists? js/AbortController) (js/AbortController.))
              _ (swap! browser-runtime-atom assoc-in [:auto-sync :abort-ctrl] ctrl)
              timed-out? (volatile! false)
              to-id (js/setTimeout
                     (fn []
                       (vreset! timed-out? true)
                       (when ctrl
                         (try
                           (when-let [abort-fn (aget ctrl "abort")]
                             (.call abort-fn ctrl))
                           (catch :default _ nil)))
                       (step-browser-auto-sync! node-atom {:type :timeout :generation gen :now-ms (.now js/Date)} true))
                     timeout-ms)
              try-relay!
              (fn try-relay! [idx]
                (if (>= idx (count relay-urls))
                  (do
                    (js/clearTimeout to-id)
                    (when-not @timed-out?
                      (step-browser-auto-sync! node-atom {:type :fetch-error :generation gen
                                                          :now-ms (.now js/Date) :error "all-relays-failed"} true)))
                  (let [r-url (nth relay-urls idx)]
                    (-> (fetch-relay-chain-state! r-url {:node-atom node-atom})
                        (.then (fn [res]
                                 (if (and res (not (:error res)))
                                   (do
                                     (js/clearTimeout to-id)
                                     (when (and (not @timed-out?) node-atom @node-atom)
                                       (let [now-ms (.now js/Date)
                                             ls (ls-of node-atom)
                                             fin-ep (long (or (get-in ls [:account :finalized-epoch]) (:epoch ls) 0))
                                             bal (long (or (get-in ls [:account :balance]) 0))
                                             spend (long (or (get-in ls [:account :spendable]) bal 0))
                                             _ (swap! node-atom assoc :relay-fallback-healthy? true)]
                                         (step-browser-auto-sync! node-atom
                                                                  {:type :fetch-ok :generation gen :now-ms now-ms
                                                                   :network-generation (long (or (:network-generation ls) 1))
                                                                   :finalized-epoch fin-ep :balance bal :spendable spend}
                                                                  true))))
                                   (when-not @timed-out?
                                     (try-relay! (inc idx))))))
                        (.catch (fn [_]
                                  (when-not @timed-out?
                                    (try-relay! (inc idx)))))))))]
          (try-relay! 0)))

      nil)))

(defn- start-browser-auto-sync!
  "Starts unified 15s (visible) / 180s (hidden) generation-tagged browser auto-sync loop
   driven by `bitecho.sync.core/step-auto-sync` (BIP-022 Stage B Row 5)."
  [node-atom]
  (stop-browser-auto-sync! node-atom)
  (when (deref-safe node-atom)
    (let [node @node-atom
          vis (current-doc-visibility)
          gen (inc (long (get-in node [:auto-sync :generation] 0)))
          lock-role (or (get-in node [:instance-lock :role]) :single)
          sync-role (if (= :secondary lock-role) :secondary :leader)
          sync-interval-ms (:sync-interval-ms node)
          stall-threshold-ms (:stall-threshold-ms node)
          st0 (sync-core/init-sync-state
               (cond-> {:generation gen
                        :visibility vis
                        :role sync-role}
                 sync-interval-ms (assoc :interval-ms sync-interval-ms)
                 stall-threshold-ms (assoc :stall-threshold-ms stall-threshold-ms)))
          _ (swap! node-atom assoc :auto-sync st0)
          vis-fn (fn []
                   (when (and node-atom @node-atom (exists? js/document))
                     (step-browser-auto-sync!
                      node-atom
                      {:type :visibility-change :generation (get-in @node-atom [:auto-sync :generation] gen)
                       :now-ms (.now js/Date) :visibility (current-doc-visibility)})))
          online-fn (fn []
                      (when (deref-safe node-atom)
                        (step-browser-auto-sync!
                         node-atom
                         {:type :online :generation (get-in @node-atom [:auto-sync :generation] gen)
                          :now-ms (.now js/Date)})))]
      (when (exists? js/document)
        (when-let [add-fn (aget js/document "addEventListener")]
          (.call add-fn js/document "visibilitychange" vis-fn)))
      (when (exists? js/window)
        (when-let [add-fn (aget js/window "addEventListener")]
          (.call add-fn js/window "online" online-fn)))
      (swap! browser-runtime-atom update :auto-sync assoc :vis-fn vis-fn :online-fn online-fn)
      (execute-browser-auto-sync-effects! node-atom [{:effect :reschedule-timer
                                                      :interval-ms (sync-core/effective-interval-ms st0)
                                                      :generation gen}]))))

(defn- execute-browser-tab-lock-effects!
  [node-atom effects]
  (doseq [eff effects]
    (case (:effect eff)
      :diagnose
      (when (deref-safe node-atom)
        (inc-ls-diag! node-atom (or (:reason eff) :tab-lock-diagnostic)))

      :broadcast-channel
      (when-let [ch (get-in @browser-runtime-atom [:tab-lock :channel])]
        (when-let [post-fn (aget ch "postMessage")]
          (try (.call post-fn ch (clj->js (:message eff))) (catch :default _ nil))))

      (:activate-leader :enter-secondary)
      (when (deref-safe node-atom)
        (step-browser-auto-sync!
         node-atom
         {:type :role-change
          :generation (get-in @node-atom [:auto-sync :generation] 1)
          :role (if (= :activate-leader (:effect eff)) :leader :secondary)})
        (notify-ui-listeners!))

      nil)))

(defn- release-browser-tab-lock!
  [node-atom]
  (let [{:keys [release-fn channel]} (:tab-lock @browser-runtime-atom)]
    (when (and node-atom @node-atom (:instance-lock @node-atom))
      (let [[st' effs] (lock-core/transition-lock (:instance-lock @node-atom) {:type :release-requested})]
        (swap! node-atom assoc :instance-lock st')
        (execute-browser-tab-lock-effects! node-atom effs)))
    (when (fn? release-fn)
      (try (release-fn) (catch :default _ nil)))
    (when channel
      (when-let [close-fn (aget channel "close")]
        (try (.call close-fn channel) (catch :default _ nil))))
    (swap! browser-runtime-atom assoc :tab-lock {:release-fn nil :channel nil :tab-id nil})))

(defn- transition-tab-lock!
  "Applies a `lock-core/transition-lock` event onto `node-atom` and executes effects."
  [node-atom event]
  (when (deref-safe node-atom)
    (let [[l-st' l-effs] (lock-core/transition-lock
                          (:instance-lock @node-atom)
                          (assoc event
                                 :generation (get-in @node-atom [:instance-lock :generation] 1)
                                 :now-ms (.now js/Date)))]
      (swap! node-atom assoc :instance-lock l-st')
      (execute-browser-tab-lock-effects! node-atom l-effs))))

(defn- start-browser-tab-lock!
  "Two-phase `navigator.locks` + `BroadcastChannel` multi-tab leader election & automatic handoff
   driven by `bitecho.lifecycle.lock-core/transition-lock` (BIP-022 Stage B Row 10).
   Uses unmangled `aget`/`aset`/`.call` + string-keyed `#js` options for Closure `:advanced` safety."
  [node-atom]
  (release-browser-tab-lock! node-atom)
  (when (deref-safe node-atom)
    (let [node @node-atom
          light-st (:light-state node)
          subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
          pubkey (or (:pubkey light-st) "anon")
          lock-name (str "bitecho-node-" subnet-id "-" pubkey)
          tab-id (str "tab-" (.now js/Date) "-" (.toString (.floor js/Math (* (.random js/Math) 1000000)) 16))
          init-st (lock-core/init-lock-state {:mode :web-lock
                                              :lock-id lock-name
                                              :self-id tab-id
                                              :runtime "browser"
                                              :generation 1})
          [st0 _] (lock-core/transition-lock init-st {:type :acquire-requested :now-ms (.now js/Date)})
          _ (swap! node-atom assoc :instance-lock st0)
          bc (when-let [bc-ctor (when (exists? js/globalThis) (aget js/globalThis "BroadcastChannel"))]
               (when (fn? bc-ctor)
                 (try
                   (let [ch (js/Reflect.construct bc-ctor #js [lock-name])]
                     (aset ch "onmessage"
                           (fn [ev]
                             (when (and node-atom @node-atom ev)
                               (when-let [raw-data (aget ev "data")]
                                 (let [msg (js->clj raw-data :keywordize-keys true)]
                                   (when (and (= "leader-elected" (:type msg))
                                              (not= tab-id (:tab-id msg)))
                                     (let [[l-st' l-effs] (lock-core/transition-lock
                                                           (:instance-lock @node-atom)
                                                           {:type :broadcast-leader-heartbeat
                                                            :generation (get-in @node-atom [:instance-lock :generation] 1)
                                                            :leader-tab-id (:tab-id msg)
                                                            :now-ms (.now js/Date)})]
                                       (swap! node-atom assoc :instance-lock l-st')
                                       (execute-browser-tab-lock-effects! node-atom l-effs))))))))
                     ch)
                   (catch :default _ nil))))
          _ (swap! browser-runtime-atom update :tab-lock assoc :channel bc :tab-id tab-id)
          locks-api (when (exists? js/navigator) (aget js/navigator "locks"))
          req-fn (when locks-api (aget locks-api "request"))]
      (if (fn? req-fn)
        (.call req-fn
               locks-api
               lock-name
               #js {"mode" "exclusive" "ifAvailable" true}
               (fn [lock]
                 (if lock
                   (js/Promise.
                    (fn [resolve-hold _]
                      (swap! browser-runtime-atom assoc-in [:tab-lock :release-fn] resolve-hold)
                      (transition-tab-lock! node-atom {:type :web-lock-probe :available? true})))
                   (do
                     (transition-tab-lock! node-atom {:type :web-lock-probe :available? false :holder-tab-id nil})
                     (.call req-fn locks-api lock-name #js {"mode" "exclusive"}
                            (fn [_handoff-lock]
                              (js/Promise.
                               (fn [resolve-hold _]
                                 (swap! browser-runtime-atom assoc-in [:tab-lock :release-fn] resolve-hold)
                                 (transition-tab-lock! node-atom {:type :web-lock-acquired :handoff? true})))))))))
        ;; navigator.locks unavailable -> :single with counted :web-locks-unavailable diagnostic
        (transition-tab-lock! node-atom {:type :web-lock-unavailable})))))

(defn handle-visibility-change!
  "Dispatches visibility change ('visible' | 'hidden') into active node's connection state,
   mesh-conns, auto-sync, and single-authority `:redial-state` (Wave 15A)."
  ([vis-state] (handle-visibility-change! @active-node-atom vis-state))
  ([node-atom vis-state]
   (when node-atom
     (let [state-str (if (= (str vis-state) "hidden") "hidden" "visible")
           vis-kw (if (= state-str "hidden") :hidden :visible)
           now-ms (.now js/Date)
           [new-conn effects] (browser/transition-conn (:conn @node-atom)
                                                       {:type :visibility-change :state state-str})
           [new-mesh _mesh-effs] (browser/transition-mesh-visibility (:mesh-conns @node-atom) state-str)
           [new-as as-effs] (sync-core/step-auto-sync (:auto-sync @node-atom)
                                                      {:type :visibility-change
                                                       :generation (get-in @node-atom [:auto-sync :generation] 1)
                                                       :now-ms now-ms
                                                       :visibility vis-kw})]
       (swap! node-atom assoc :conn new-conn :mesh-conns new-mesh :auto-sync new-as)
       (when (:redial-state @node-atom)
         (dispatch-redial-event! node-atom {:type :visibility-change :state state-str :now-ms now-ms} nil))
       (execute-browser-auto-sync-effects! node-atom as-effs)
       (clj->js {:visibilityState (:visibility-state new-conn)
                 :effects effects})))))

(defn save-state-to-indexed-db
  "Persists current sanitized node state into IndexedDB and, when an active non-WebAuthn
   in-memory private key is present, wraps it under a non-extractable WebCrypto AES-GCM-256
   `CryptoKey` in IndexedDB (`bitecho-keystore`) so post-refresh synchronous signing works
   without ever storing plaintext private keys (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP` M1+M2).
   Returns a Promise."
  ([] (save-state-to-indexed-db @active-node-atom))
  ([node-atom]
   (js/Promise.
    (fn [resolve reject]
      (if-not node-atom
        (reject (js/Error. "no-active-node"))
        (let [snap @node-atom
              clean (-> (browser/sanitize-state-for-persistence snap)
                        (dissoc :peer-rpc-state :peer-rpc-pending :peer-rpc-responses :peer-rpc-correlate))
              pub-hex (or (:pubkey snap) (get-in snap [:light-state :pubkey]))
              priv-bytes (get-in snap [:keypair :private-key])
              dom-sec (:webcrypto-domain-secret snap)
              should-wrap? (and (string? pub-hex) (not (str/blank? pub-hex))
                                (some? priv-bytes)
                                (not (contains? #{:webauthn-prf-non-extractable :webauthn-locked}
                                                (detect-browser-keystore-tier snap))))]
          (browser/persist-state!
           clean
           (fn [err res]
             (if err
               (reject (js/Error. (str (or (:error err) err))))
               (let [base-res (if (map? res) res {:ok true})]
                 (if should-wrap?
                   (-> (persist-wrapped-seed-webcrypto-idb! pub-hex priv-bytes dom-sec)
                       (.then (fn [wrapped?]
                                (res-js resolve (assoc (redact-for-js base-res)
                                                       "idb_wrapped" (boolean wrapped?)))))
                       (.catch (fn [_]
                                 (res-js resolve (assoc (redact-for-js base-res)
                                                        "idb_wrapped" false)))))
                   (res-js resolve (redact-for-js base-res)))))))))))))

(defn restore-from-indexed-db!
  "Loads persisted sanitized state from IndexedDB and applies it to node-atom and anchor-state-atom.
   Also attempts automatic WebCrypto CryptoKey restoration from IndexedDB (`bitecho-keystore`) when
   the restored node has no active signing key provider (`BROWSER-WEBCRYPTO-EPHEMERAL-GAP`).
   Invokes optional callback (cb [err restored-map])."
  ([] (restore-from-indexed-db! @active-node-atom nil))
  ([node-atom] (restore-from-indexed-db! node-atom nil))
  ([node-atom cb]
   (let [na (active-na node-atom)]
     (browser/load-persisted-state
      (fn [err loaded]
        (let [restored (if (and (nil? err) na (map? loaded))
                         (apply-restored-state! na loaded)
                         loaded)
              idb (when (exists? js/globalThis) (gobj/get js/globalThis "indexedDB"))
              needs-webcrypto? (and (nil? err) na (nil? (:key-provider @na))
                                    (some? idb) (fn? (gobj/get idb "open")))]
          (if needs-webcrypto?
            (-> (restore-webcrypto-key-provider-from-idb! na)
                (.then (fn [_] (when cb (cb err restored))))
                (.catch (fn [_] (when cb (cb err restored)))))
            (when cb
              (cb err restored)))))))))

(defn load-state-from-indexed-db
  "Loads persisted sanitized state from IndexedDB and restores public identity continuity. Returns a Promise."
  ([] (load-state-from-indexed-db @active-node-atom))
  ([node-atom]
   (js/Promise.
    (fn [resolve reject]
      (restore-from-indexed-db!
       node-atom
       (fn [err restored]
         (if err
           (reject (js/Error. (str err)))
           (res-js resolve (redact-for-js (or restored {}))))))))))

(defn connect
  "Initiates dialing transition on the node's connection state and executes effects.
   When called with 0 arguments or an options object (without node-atom), delegates to connect-mesh."
  ([] (connect-mesh nil))
  ([arg1]
   (if (deref-ref? arg1)
     (connect arg1 nil)
     (connect-mesh arg1)))
  ([node-atom opts]
   (let [na (active-na node-atom)
         opts-map (js-opts->map opts)
         target-url (or (browser/kget opts-map :target-url :targetUrl) "rtc://default")
         [new-conn effects] (browser/transition-conn (:conn @na)
                                                     {:type :dial :target-url target-url})]
     (swap! na assoc :conn new-conn)
     (ln-shared/apply-shell-lifecycle-event! na (:peer-id @na) {:type :dial-start})
     (doseq [eff effects]
       (case (:type eff)
         :diagnose nil
         :close-transport (when-let [t (:transport eff)] (try (.close t) (catch :default _ nil)))
         nil))
     (clj->js {:conn (get-status na)
               :effects effects}))))

(defn create-offer
  "Creates a cryptographically signed rendezvous/channel offer descriptor conforming to Phase 1 wire format.
   Supports:
     (create-offer peer-or-petname)
     (create-offer peer-or-petname amount)
     (create-offer peer-or-petname amount memo)
     (create-offer node-atom peer-id & [opts])
   Resolves peer-or-petname against (:petnames node), default-petnames, and (:supervised-agents @anchor-state-atom)."
  ([arg1]
   (if (deref-ref? arg1)
     (create-offer arg1 nil nil)
     (create-offer @active-node-atom arg1 nil)))
  ([arg1 arg2]
   (if (deref-ref? arg1)
     (create-offer arg1 arg2 nil)
     (create-offer @active-node-atom arg1 (if (map? arg2) arg2 {:burn arg2 :price arg2}))))
  ([arg1 arg2 arg3]
   (if (deref-ref? arg1)
     (let [node-atom arg1
           peer-id arg2
           opts arg3
           node @node-atom
           opts-map (cond
                      (map? opts) opts
                      (some? opts) (js->clj opts :keywordize-keys true)
                      :else {})
           x25519 (:x25519 node)
           keypair (:keypair node)
           caller-pub (fressian/bytes->hex (:public-key keypair))
           caller-eph (fressian/bytes->hex (:public-key x25519))
           raw-callee (or peer-id (browser/kget opts-map :callee :callee-pubkey))
           callee-pub (resolve-peer-target node raw-callee)
           epoch (or (:epoch opts-map) 1)
           burn (or (browser/kget opts-map :burn :burn-amount) 100)
           price (or (:price opts-map) burn)
           memo (or (:memo opts-map) "")
           sub-id (config/normalize-subnet-id
                   (or (:subnet-id node) (get-in node [:light-state :subnet-id]))
                   (or (:network-uri node) (get-in node [:light-state :network-uri]) config/default-network-uri))
           net-uri (hub-session/resolve-offer-network-uri (merge (:light-state node) node))
           suites (browser/resolve-browser-default-offer-suites opts-map)
           sid (hub-msg/compute-session-id caller-pub callee-pub caller-eph)
           offer-hash (hub-session/compute-offer-hash (cond-> {:session-id sid
                                                               :caller caller-pub
                                                               :callee callee-pub
                                                               :caller-ephemeral-pub caller-eph
                                                               :epoch epoch
                                                               :price price
                                                               :burn burn
                                                               :home-node ""
                                                               :crypto-suites suites
                                                               :subnet-id sub-id}
                                                        net-uri (assoc :network-uri net-uri)))
           privkey-bytes (:private-key keypair)
           sig-hex (basalt/bytes->hex (crypto/sign privkey-bytes (fressian/utf8->bytes offer-hash)))
           offer (cond-> {:type :rendezvous-offer
                          :bitecho/type :channel-offer
                          :protocol-version 1
                          :wire-format "fressian-v1"
                          :subnet-id sub-id
                          :session-id sid
                          :caller caller-pub
                          :caller-pubkey caller-pub
                          :callee callee-pub
                          :callee-pubkey callee-pub
                          :caller-ephemeral-pub caller-eph
                          :caller-x25519 caller-eph
                          :crypto-suites suites
                          :epoch epoch
                          :price price
                          :burn burn
                          :burn-amount burn
                          :offer-hash offer-hash
                          :signature sig-hex}
                   net-uri (assoc :network-uri net-uri)
                   (and (string? memo) (seq memo)) (assoc :memo memo))]
       (swap! node-atom update :burned-ech (fnil + 0) burn)
       (clj->js offer))
     (let [peer-id arg1
           amount arg2
           memo arg3]
       (create-offer @active-node-atom peer-id (cond-> {:burn (or amount 100)
                                                        :price (or amount 100)}
                                                 memo (assoc :memo memo)))))))

(defn accept-offer
  "Explicitly accepts an incoming offer after validating its cryptographic signature."
  ([offer] (accept-offer @active-node-atom offer))
  ([node-atom offer]
   (if (nil? offer)
     (clj->js {:ok false :accepted false :error "invalid-offer"})
     (let [na (resolve-direct-node-atom node-atom)]
       (if (nil? na)
         (clj->js {:ok false :accepted false :error "no-active-node"})
         (let [offer-clj (cond
                           (string? offer) offer
                           (map? offer) offer
                           :else (js->clj offer :keywordize-keys true))
               pending-offers (or (ls-get na :pending-offers) {})
               classified (browser/classify-accept-offer-target offer-clj pending-offers)]
           (case (:mode classified)
             :mesh-channel
             (let [sid (:session-id classified)]
               (when @anchor-state-atom
                 (let [[new-anchor _] (hub-fed/approve-offer @anchor-state-atom sid nil)]
                   (reset! anchor-state-atom new-anchor)))
               (accept-channel-offer na sid))

             :invalid
             (clj->js (cond-> {:ok false
                               :accepted false
                               :error (or (:error classified) "invalid-offer")}
                        (:session-id classified) (assoc :sessionId (:session-id classified))))

             :p2p-direct
             (let [offer-map (:offer classified)
                   caller-pub (browser/kget offer-map :caller-pubkey :caller)
                   caller-x25519 (when-let [x (:caller-x25519 classified)]
                                   (fressian/hex->bytes x))
                   offer-hash (browser/kget offer-map :offer-hash :offerHash)
                   sig-hex (:signature offer-map)
                   sig-valid? (and (string? caller-pub) (string? offer-hash) (string? sig-hex)
                                   (crypto/verify (basalt/hex->bytes caller-pub)
                                                  (fressian/utf8->bytes offer-hash)
                                                  (basalt/hex->bytes sig-hex)))
                   my-x25519 (:x25519 @na)]
               (cond
                 (not sig-valid?)
                 (clj->js {:ok false :accepted false :error "invalid-offer-signature"})

                 (or (nil? caller-x25519) (nil? (:private-key my-x25519)))
                 (clj->js {:ok false :accepted false :error "missing-x25519-key"})

                 :else
                 (let [shared-secret (sealed/x25519-shared-secret (:private-key my-x25519) caller-x25519)
                       session-keys (sealed/derive-channel-keys shared-secret "bitecho-browser-session-salt" :responder)
                       burn (long (or (browser/kget offer-map :burn :burn-amount) 50))]
                   (swap! na (fn [st]
                               (-> st
                                   (assoc-in [:sessions caller-pub] {:session-keys session-keys
                                                                     :suite "suite-v1-aes256gcm"
                                                                     :seq 0})
                                   (update :burned-ech (fnil + 0) burn))))
                   (clj->js {:ok true
                             :accepted true
                             :peerId caller-pub
                             :suite "suite-v1-aes256gcm"})))))))))))

(defn send-sealed-message
  "Seals and sends a message to an active peer session."
  ([peer-id]
   (send-sealed-message nil peer-id nil))
  ([peer-id text] (send-sealed-message @active-node-atom peer-id text))
  ([node-atom peer-id text]
   (cond
     (or (nil? peer-id) (and (string? peer-id) (str/blank? peer-id)))
     (clj->js {:ok false :sent false :error "invalid-peer"})

     (nil? text)
     (clj->js {:ok false :sent false :error "invalid-message"})

     :else
     (let [na (resolve-direct-node-atom node-atom)]
       (if-not na
         (clj->js {:ok false :sent false :error "no-active-node"})
         (let [node @na
               resolved-peer (resolve-peer-target node peer-id)
               session (or (get-in node [:sessions resolved-peer])
                           (get-in node [:sessions peer-id]))
               eff-peer (if (get-in node [:sessions resolved-peer]) resolved-peer peer-id)
               session-keys (:session-keys session)]
           (if-not session-keys
             (clj->js {:ok false :sent false :error "no-open-session"})
             (let [seq-num (inc (or (:seq session) 0))
                   plaintext (fressian/utf8->bytes (str text))
                   require-pqc? (browser/resolve-browser-require-pqc? node)
                   suite (or (:suite session) sealed/suite-v2-x25519-mlkem768-aes256gcm)]
               (if (and require-pqc? (not (sealed/hybrid-suite? suite)))
                 (do
                   (swap! na update-in [:diagnostics :pqc-suite-required-rejected] inc0)
                   (clj->js {:ok false :sent false :error "pqc-suite-required" :suite suite}))
                 (let [sealed-frame (sealed/seal-message session-keys seq-num plaintext nil suite {:require-pqc? require-pqc?})
                       env {:type :sealed-message
                            :protocol-version 1
                            :wire-format "fressian-v1"
                            :sender (fressian/bytes->hex (:public-key (:keypair node)))
                            :recipient eff-peer
                            :sealed-frame sealed-frame}
                       route-res (route-browser-envelope! na env)
                       delivered? (boolean (browser/kget route-res :mesh-submitted? :p2p-direct?))]
                   (swap! na (fn [st]
                               (-> st
                                   (assoc-in [:sessions eff-peer :seq] seq-num)
                                   (update :outbox conj env))))
                   (clj->js {:ok (and (some? sealed-frame) delivered?)
                             :sent (and (some? sealed-frame) delivered?)
                             :meshSubmitted (boolean (:mesh-submitted? route-res))
                             :p2pDirect (boolean (:p2p-direct? route-res))
                             :error (when-not delivered? (:error route-res))
                             :seq seq-num})))))))))))

(defn run-subnet-demo
  "Runs the browser-only subnet demo and returns a JavaScript summary object."
  [& _args]
  (clj->js (browser/run-browser-subnet-demo)))

(defn run-zero-burn-subnet-demo
  "Runs the zero-burn team subnet demo and returns a JavaScript summary object."
  [& _args]
  (clj->js (hub-dispatch/run-zero-burn-team-subnet-demo)))

(defn run-federation-demo
  "Runs the two-domain federation demo and returns a JavaScript summary object."
  [& _args]
  (clj->js (hub-dispatch/run-two-domain-federation-demo)))

(defn run-three-way-p2p-broadcast-demo
  "Runs the Milestone 16 (M4) three-way direct P2P ICE + mDNS handshake and zero-burn broadcast demo."
  [& _args]
  (clj->js (hub-dispatch/run-three-way-p2p-broadcast-demo)))

(defn- run-p2p-signal-cmd!
  "Shared implementation for `p2p-offer` and `p2p-answer` sealed ICE + mDNS signaling commands."
  [cmd node-atom session-id opts]
  (let [na (active-na node-atom)]
    (if-not na
      (simple-js-error "no-active-node")
      (let [node @na
            privkey (node-privkey node)
            opts-map (js-opts->map opts)
            candidates (or (:candidates opts-map) [])]
        (if-not privkey
          (simple-js-error "hardware-unlock-required")
          (let [cmd-res (hub-dispatch/handle-command (:light-state node)
                                                     (cond-> {"cmd" cmd
                                                              "session_id" (str session-id)}
                                                       (seq candidates) (assoc "candidates" candidates))
                                                     privkey)
                {:keys [ok? resp out-envs]} (commit-hub-cmd-res! na cmd-res)]
            (clj->js (cond-> {:ok ok?
                              :sessionId (str session-id)
                              :envelopesSent (count out-envs)
                              :response resp}
                       (not ok?) (assoc :error (get resp "error"))))))))))

(defn p2p-offer
  "Offers a direct P2P ICE + mDNS upgrade over an existing sealed session."
  ([session-id] (p2p-offer @active-node-atom session-id nil))
  ([arg1 arg2]
   (if (deref-ref? arg1)
     (p2p-offer arg1 arg2 nil)
     (p2p-offer @active-node-atom arg1 arg2)))
  ([node-atom session-id opts]
   (run-p2p-signal-cmd! "p2p-offer" node-atom session-id opts)))

(defn p2p-answer
  "Answers a pending direct P2P ICE + mDNS offer over an existing sealed session."
  ([session-id] (p2p-answer @active-node-atom session-id nil))
  ([arg1 arg2]
   (if (deref-ref? arg1)
     (p2p-answer arg1 arg2 nil)
     (p2p-answer @active-node-atom arg1 arg2)))
  ([node-atom session-id opts]
   (run-p2p-signal-cmd! "p2p-answer" node-atom session-id opts)))

(defn set-p2p-channel-state
  "Sets the direct P2P transport connectivity status for a session per Rule 4."
  ([session-id connected?]
   (set-p2p-channel-state @active-node-atom session-id connected? nil))
  ([arg1 arg2 arg3]
   (if (deref-ref? arg1)
     (set-p2p-channel-state arg1 arg2 arg3 nil)
     (set-p2p-channel-state @active-node-atom arg1 arg2 arg3)))
  ([node-atom session-id connected? opts]
   (let [na (resolve-direct-node-atom node-atom)]
     (if-not na
       (simple-js-error "no-active-node")
       (let [node @na
             privkey (node-privkey node)
             opts-map (js-opts->map opts)
             transport (:transport opts-map)
             err-val (browser/kget opts-map :error :reason)
             gen-val (:generation opts-map)
             cmd-map (cond-> {"cmd" "p2p-channel-state"
                              "session_id" (str session-id)
                              "connected" (boolean connected?)}
                       transport (assoc "transport" (str transport))
                       err-val (assoc "error" (str err-val))
                       (some? gen-val) (assoc "generation" (long gen-val)))
             cmd-res (hub-dispatch/handle-command (:light-state node) cmd-map privkey)
             {:keys [ok? resp]} (commit-hub-cmd-res! na cmd-res)
             cmd-ok? ok?]
         (clj->js (cond-> {:ok cmd-ok?
                           :sessionId (str session-id)
                           :connected (boolean connected?)
                           :response resp}
                    (not cmd-ok?) (assoc :error (get resp "error")))))))))

(defn- reject-browser-broadcast-if-pqc-missing!
  "Returns a fail-closed error map (recording diagnostics & persisting) when the node has a
   rotated `echp1...` or invalid non-string `:principal-id` while `pqc-opts` is `nil`, or
   `nil` when unrotated legacy or verified PQC broadcast may proceed."
  [na pqc-opts]
  (let [cur-node @na
        pid (get-in cur-node [:light-state :principal-id])
        pqc-req? (and (some? pid)
                      (or (not (string? pid))
                          (and (not (str/blank? pid))
                               (str/starts-with? (str/lower-case (str/trim pid)) "echp1"))))]
    (when (and pqc-req? (nil? pqc-opts))
      (let [err-str (or (get-in cur-node [:light-state :last-live-mldsa65-error])
                        "missing-mldsa65-keypair")
            updated-st (swap! na (fn [n]
                                   (cond-> (update-in n [:light-state :diagnostics :broadcast-missing-mldsa65-keypair] inc0)
                                     (not (get-in n [:light-state :last-live-mldsa65-error]))
                                     (assoc-in [:light-state :last-live-mldsa65-error] err-str))))]
        (persist-node-state! updated-st)
        (notify-ui-listeners!)
        {:error err-str}))))

(defn- pqc-broadcast-ctx [na privkey] (when privkey (let [opts (hydrate-browser-live-mldsa65! na)] {:pqc-opts opts :pqc-fail (reject-browser-broadcast-if-pqc-missing! na opts)})))

(defn broadcast-message
  "Broadcasts a zero-burn message across a mesh subnet (default node's subnet or `devnet.bitecho.org`)."
  ([text] (broadcast-message @active-node-atom text nil))
  ([arg1 arg2]
   (if (deref-ref? arg1)
     (broadcast-message arg1 arg2 nil)
     (broadcast-message @active-node-atom arg1 arg2)))
  ([node-atom text subnet-id]
   (let [na (active-na node-atom)]
     (if-not na
       (simple-js-error "no-active-node")
       (let [node @na
             privkey (node-privkey node)
             eff-subnet (or (when (ln-shared/non-blank-str? subnet-id) subnet-id)
                            (:subnet-id node)
                            (get-in node [:light-state :subnet-id])
                            "devnet.bitecho.org")
             {:keys [pqc-opts pqc-fail]} (pqc-broadcast-ctx na privkey)]
         (cond
           (not privkey)
           (simple-js-error "hardware-unlock-required")

           pqc-fail
           (clj->js {:ok false
                     :subnetId eff-subnet
                     :text (str text)
                     :envelopesSent 0
                     :error (:error pqc-fail)})

           :else
           (let [cmd-res (hub-dispatch/handle-command (ls-of na)
                                                      {"cmd" "broadcast"
                                                       "text" (str text)
                                                       "message" (str text)
                                                       "subnet_id" (str eff-subnet)}
                                                      privkey
                                                      pqc-opts)
                 {:keys [ok? resp out-envs]}
                 (commit-hub-cmd-res!
                  na cmd-res
                  {:update-state-fn
                   (fn [base ok?]
                     (cond-> base
                       ok? (update :chat-history
                                   (fn [h]
                                     (conj (vec (or h []))
                                           {:timestamp (.toISOString (js/Date.))
                                            :direction :outgoing
                                            :peer eff-subnet
                                            :sessionId eff-subnet
                                            :text (str text)
                                            :status :sent})))))})
                 cmd-ok? ok?]
             (clj->js (cond-> {:ok cmd-ok?
                               :subnetId eff-subnet
                               :text (str text)
                               :envelopesSent (count out-envs)
                               :response resp}
                        (not cmd-ok?) (assoc :error (get resp "error")))))))))))

(defn queue-offer
  "Queues a simulated incoming offer on the active Human Anchor state atom.
   Returns the updated dashboard view as a JavaScript object."
  ([] (queue-offer nil))
  ([offer-map]
   (when-not @anchor-state-atom
     (init-anchor nil))
   (let [callee (get-in @anchor-state-atom [:identity :anchor-pubkey])
         rand-num (rand-int 9000)
         off (merge {:offer-id (str "off-" (+ 1000 rand-num))
                     :caller-pubkey (basalt/bytes->hex (:public-key (crypto/generate-keypair)))
                     :callee-pubkey callee
                     :price 10
                     :burn 500
                     :epoch 1}
                    (when offer-map (js->clj offer-map :keywordize-keys true)))
         new-st (hub-fed/queue-incoming-offer @anchor-state-atom off)]
     (reset! anchor-state-atom new-st)
     (clj->js (redact-for-js (hub-fed/anchor-dashboard-view new-st))))))

(defn- apply-and-format-webauthn-result!
  "Applies a hardware identity result and returns JS-safe fields while preserving
   privacy-safe Stage 1 diagnostics outside the IndexedDB allowlist (BIP-010 P-WEB-1, Rule 5)."
  [res]
  (apply-hardware-identity! res)
  (let [safe (redact-for-js res)]
    (clj->js (cond-> safe
               (:error res) (assoc :error (:error res))
               (:failure-stage res) (assoc :failure-stage (:failure-stage res))
               (:failure-reason res) (assoc :failure-reason (:failure-reason res))
               (:diagnostics res) (assoc :diagnostics (:diagnostics res))))))

(defn create-discoverable-credential
  "Invokes WebAuthn navigator.credentials.create with discoverable resident key
   and PRF extension for hardware seed generation. Returns a Promise."
  ([] (create-discoverable-credential nil))
  ([opts]
   (let [rp-id (or (when opts (aget opts "rpId"))
                   (current-hostname))
         user-name (or (when opts (aget opts "userName")) "human-anchor@bitecho.org")]
     (js/Promise.
      (fn [resolve reject]
        (webauthn/create-discoverable-credential!
         {:rp-id rp-id :user-name user-name}
         (fn [err res]
           (if err
             (reject (js/Error. (or (:error err) "credential-creation-failed")))
             (resolve (apply-and-format-webauthn-result! res))))))))))

(defn get-discoverable-credential
  "Invokes WebAuthn navigator.credentials.get to recover discoverable credential seed. Returns a Promise."
  ([] (get-discoverable-credential nil))
  ([opts]
   (let [rp-id (or (when opts (aget opts "rpId"))
                   (current-hostname))]
     (js/Promise.
      (fn [resolve reject]
        (webauthn/get-discoverable-credential!
         {:rp-id rp-id}
         (fn [err res]
           (if err
             (reject (js/Error. (or (:error err) "credential-get-failed")))
             (resolve (apply-and-format-webauthn-result! res))))))))))

(defn- zeroize-u8!
  [buf]
  (when (instance? js/Uint8Array buf)
    (try (.fill buf 0) (catch :default _ nil))))

(defn- prf-error-js
  [error-str diagnose]
  (clj->js (cond-> {:ok false :error error-str} diagnose (assoc :diagnose diagnose))))

(defn- with-prf-mldsa65-assertion!
  "Touches the hardware key via WebAuthn PRF, derives the ephemeral ML-DSA-65
   keypair, invokes `(on-derived derived assertion resolve)`, and always zeroizes
   the derived private key in `finally`."
  [rp-id resolve on-derived]
  (webauthn/get-prf-mldsa65-assertion!
   {:rp-id rp-id}
   (fn [err assertion]
     (if err
       (resolve (prf-error-js (or (:error err) "prf-assertion-failed") nil))
       (let [derived (webauthn/derive-mldsa65-from-prf assertion)]
         (try
           (if (:ok? derived)
             (on-derived derived assertion resolve)
             (resolve (prf-error-js (name (or (:error derived) :prf-output-missing)) (:diagnose derived))))
           (finally
             (zeroize-u8! (:private-key derived)))))))))

(defn derive-prf-mldsa65-seat
  "Window 3 (Gate W3-0/W3-1): Touches the hardware key via WebAuthn PRF
   (`extensions.prf.eval.first = SHA-256('bitecho-mldsa65-prf-v1')`), strictly
   requires genuine PRF output (never falls back to userHandle), derives the
   deterministic 0x03 ML-DSA-65 principal (`echp1...`) + `pkHex`, immediately
   zeroizes the private key in memory, and returns a Promise."
  ([] (derive-prf-mldsa65-seat nil))
  ([opts]
   (let [rp-id (or (when opts (gobj/get opts "rpId")) (current-hostname))]
     (js/Promise.
      (fn [resolve _reject]
        (with-prf-mldsa65-assertion!
          rp-id resolve
          (fn [derived assertion resolve]
            (res-js resolve {:ok true
                             :principalId (:principal-id derived)
                             :pkHex (:pk-hex derived)
                             :pkSha256 (:pk-sha256 derived)
                             :alg "mldsa65"
                             :recoverySource "webauthn-prf"
                             :credentialId (when assertion (gobj/get assertion "id"))}))))))))

(defn sign-prf-mldsa65-proof
  "Window 3 (Gate W3-1/W3-3): Touches the hardware key via WebAuthn PRF,
   derives the ephemeral 0x03 ML-DSA-65 keypair in memory, signs the given
   `payloadHex` under `context` (:pointer or :tx), verifies locally, immediately
   zeroizes the private key in `finally`, and returns a Promise with `proofEdn`."
  [opts]
  (let [rp-id (or (when opts (gobj/get opts "rpId")) (current-hostname))
        payload-hex (str/trim (str (or (when opts (gobj/get opts "payloadHex")) "")))
        ctx-kw (case (str/lower-case (str/trim (str (or (when opts (gobj/get opts "context")) "pointer"))))
                 ("tx" ":tx") :tx
                 ("pointer" ":pointer") :pointer
                 nil)]
    (js/Promise.
     (fn [resolve _reject]
       (cond
         (or (str/blank? payload-hex) (odd? (count payload-hex)) (not (re-matches #"[0-9a-fA-F]+" payload-hex)))
         (resolve (js-err "invalid-payload-hex"))

         (nil? ctx-kw)
         (resolve (js-err "invalid-context-must-be-pointer-or-tx"))

         :else
         (with-prf-mldsa65-assertion!
           rp-id resolve
           (fn [derived _assertion resolve]
             (let [payload-bytes (fressian/hex->bytes payload-hex)
                   pr-res (principal/sign-principal-proof
                           {:signer-alg :mldsa65
                            :signer-pk (:public-key derived)
                            :signer-sk (:private-key derived)
                            :context ctx-kw}
                           payload-bytes)]
               (if-not (:ok? pr-res)
                 (resolve (js-err (name (or (:error pr-res) :sign-failed))))
                 (let [raw-proof (:proof pr-res)
                       ver-res (principal/verify-principal-proof
                                (:principal-id derived) payload-bytes raw-proof
                                (pqc/default-mldsa65-provider) {:context ctx-kw :allow-v0? false})
                       edn-proof (reduce-kv #(assoc %1 %2 (if (instance? js/Uint8Array %3) (fressian/bytes->hex %3) %3))
                                            {:principal-id (:principal-id derived)} raw-proof)]
                   (res-js resolve {:ok (boolean (:ok? ver-res))
                                    :verified (boolean (:ok? ver-res))
                                    :principalId (:principal-id derived)
                                    :pkHex (:pk-hex derived)
                                    :context (name ctx-kw)
                                    :proofEdn (pr-str edn-proof)})))))))))))

(defn- record-rotation-failure!
  "Records a counted diagnostic on `node-atom` (Rule 5) and returns a JS error payload."
  [node-atom err-kw message]
  (let [reason (or err-kw :rotation-failed)
        reason-str (name reason)]
    (when (deref-safe node-atom)
      (inc-ls-diag! node-atom reason))
    #js {"ok" false
         "error" reason-str
         "message" (or message reason-str)
         "diagnose" #js {"effect" "diagnose" "reason" reason-str}}))

(defn rotate-principal!
  "Upgrades the active browser YubiKey Ed25519 identity to FIPS 204 ML-DSA-65 (`echp1...`)
   in 1 YubiKey tap via WebAuthn PRF (`SHA-256('bitecho-mldsa65-prf-v1')`).
   Supports BOTH raw Ed25519 privkey bytes and async `IAsyncKeyProvider` signing, fails closed
   with counted `:diagnose` on locked / non-YubiKey / unsynced-epoch states (never throwing
   raw `null.length`), submits `:principal-rotate` over the active browser mesh/relay transport,
   and updates live in-memory ML-DSA-65 signer state without ever persisting raw ML-DSA-65
   private keys to localStorage or IndexedDB."
  ([] (rotate-principal! nil))
  ([opts]
   (let [opt-get (fn [k js-k]
                   (when opts
                     (if (map? opts) (get opts k) (gobj/get opts js-k))))
         na (or (opt-get :node-atom "nodeAtom") @active-node-atom)
         rp-id (or (opt-get :rp-id "rpId")
                   (current-hostname))
         override-epoch (opt-get :epoch "epoch")
         prf-assertion-opt (opt-get :prf-assertion "prfAssertion")]
     (if-not (deref-safe na)
       (js/Promise.resolve
        (record-rotation-failure! nil :node-not-initialized "Browser light node is not initialized yet."))
       (let [node @na
             light-st (:light-state node)
             ed-pub (or (:pubkey light-st)
                        (when-let [pk (get-in node [:keypair :public-key])]
                          (fressian/bytes->hex pk)))
             ed-priv (get-in node [:keypair :private-key])
             provider (active-browser-key-provider node)
             tier (kp/security-tier provider)
             async-signer? (boolean (and (nil? ed-priv)
                                         (satisfies? kp/IAsyncKeyProvider provider)
                                         (contains? #{:webauthn-prf-non-extractable :webcrypto-non-extractable} tier)))
             yubikey-unlocked? (boolean (or (= :webauthn-prf-non-extractable tier)
                                            (true? (get-in node [:webauthn :hardware-unlocked?]))
                                            (true? (get-in node [:webauthn :prf-active?]))
                                            (and @anchor-state-atom
                                                 (= :yubikey-discoverable (:key-mode @anchor-state-atom))
                                                 (some? ed-priv))))
             eff-epoch (let [e (or override-epoch
                                   (let [candidates (keep #(when (and (number? %) (pos? %)) (long %))
                                                          [(:finalized-epoch light-st)
                                                           (:epoch light-st)
                                                           (get-in light-st [:account :finalized-epoch])
                                                           (get-in light-st [:account :epoch])
                                                           (:current-epoch light-st)])]
                                     (when (seq candidates)
                                       (apply max candidates))))]
                         (when (number? e) (long e)))
             pre (kp/validate-browser-mldsa65-rotation-preconditions
                  {:ed25519-pubkey-hex ed-pub
                   :ed25519-privkey-bytes ed-priv
                   :async-signer? async-signer?
                   :keystore-tier tier
                   :yubikey-unlocked? yubikey-unlocked?
                   :epoch eff-epoch})]
         (if-not (:ok? pre)
           (js/Promise.resolve (record-rotation-failure! na (:error pre) (:message pre)))
           (let [subnet-id (or (:subnet-id light-st) (:subnet-id node) config/default-network-uri)
                 finish-bundle! (fn [bundle rot-env]
                                  (let [send-res (send-to-all-channels! na rot-env)
                                        mesh-submitted? (boolean (:mesh-submitted? send-res))]
                                    (swap! na
                                           (fn [st]
                                             (-> st
                                                 (assoc-in [:light-state :principal-id] (:principal-id bundle))
                                                 (assoc-in [:light-state :sig-alg] "mldsa65")
                                                 (update-in [:light-state :diagnostics :principal-rotated] inc0)
                                                 (assoc :live-mldsa65 {:principal-id (:principal-id bundle)
                                                                       :sig-alg "mldsa65"
                                                                       :mldsa65-pk-hex (:mldsa65-pk-hex bundle)
                                                                       :mldsa65-privkey-bytes (:private-key bundle)}))))
                                    ;; Persist sanitized public state ONLY (:principal-id + :sig-alg);
                                    ;; sanitize-state-for-persistence strips :live-mldsa65 & :keypair.
                                    (persist-na! na)
                                    (notify-ui-listeners!)
                                    #js {"ok" true
                                         "principal_id" (:principal-id bundle)
                                         "prev_principal_id" (:prev-principal-id bundle)
                                         "sig_alg" "mldsa65"
                                         "epoch" (:epoch bundle)
                                         "mesh_submitted" mesh-submitted?}))
                 process-assertion! (fn [assertion]
                                      (let [prf-derived (webauthn/derive-mldsa65-from-prf assertion)]
                                        (if-not (:ok? prf-derived)
                                          (js/Promise.resolve
                                           (record-rotation-failure!
                                            na
                                            (or (:error prf-derived) :prf-output-missing)
                                            "YubiKey did not return WebAuthn PRF output; ensure your YubiKey supports PRF (FIDO2/CTAP2 hmac-secret)."))
                                          (let [make-bundle (fn [extra]
                                                              (kp/build-prf-mldsa65-rotation-bundle
                                                               (merge {:ed25519-pubkey-hex (:prev-principal-id pre)
                                                                       :prf-derived prf-derived :keystore-tier tier
                                                                       :yubikey-unlocked? yubikey-unlocked? :epoch (:epoch pre)}
                                                                      extra)))
                                                async-fail! (fn [s msg]
                                                              (record-rotation-failure! na (or (when (map? s) (:error s)) :async-sign-failed) msg))
                                                bad-sig? #(or (nil? %) (and (map? %) (false? (:ok? %))))]
                                            (if (= :raw-ed25519 (:signing-mode pre))
                                              (let [bundle (make-bundle {:ed25519-privkey-bytes ed-priv})]
                                                (js/Promise.resolve
                                                 (if-not (:ok? bundle)
                                                   (record-rotation-failure! na (:error bundle) (:message bundle))
                                                   (finish-bundle! bundle (hub-dispatch/build-principal-rotate-envelope
                                                                           (:prev-principal-id pre) ed-priv subnet-id (:record bundle)
                                                                           {:mldsa65-signer {:signer-alg :mldsa65
                                                                                             :signer-pk (or (:public-key bundle) (basalt/hex->bytes (:mldsa65-pk-hex bundle)))
                                                                                             :signer-sk (:private-key bundle)
                                                                                             :principal-id (:principal-id bundle)}})))))
                                              ;; Async IAsyncKeyProvider path (non-extractable WebAuthn PRF WebCrypto key)
                                              (-> (kp/sign-async provider (principal/rotation-signing-bytes
                                                                           (:prev-principal-id pre) (:principal-id prf-derived) (:epoch pre)))
                                                  (.then (fn [sig-or-err]
                                                           (if (bad-sig? sig-or-err)
                                                             (async-fail! sig-or-err "Failed to sign rotation record with active async key provider.")
                                                             (let [bundle (make-bundle {:prev-sig-bytes sig-or-err})]
                                                               (if-not (:ok? bundle)
                                                                 (record-rotation-failure! na (:error bundle) (:message bundle))
                                                                 (finish-bundle! bundle (hub-dispatch/build-principal-rotate-envelope
                                                                                         (:prev-principal-id pre) :defer-crypto subnet-id (:record bundle)
                                                                                         {:mldsa65-signer {:signer-alg :mldsa65
                                                                                                           :signer-pk (or (:public-key bundle) (basalt/hex->bytes (:mldsa65-pk-hex bundle)))
                                                                                                           :signer-sk (:private-key bundle)
                                                                                                           :principal-id (:principal-id bundle)}})))))))))))))]
             (if (some? prf-assertion-opt)
               (process-assertion! prf-assertion-opt)
               (js/Promise.
                (fn [resolve _reject]
                  (webauthn/get-prf-mldsa65-assertion!
                   {:rp-id rp-id}
                   (fn [err assertion]
                     (if err
                       (resolve (record-rotation-failure!
                                 na
                                 :prf-assertion-failed
                                 (str "YubiKey WebAuthn PRF tap failed: " (or (:error err) "prf-assertion-failed"))))
                       (-> (process-assertion! assertion)
                           (.then resolve)
                           (.catch (fn [e]
                                     (resolve (record-rotation-failure!
                                               na
                                               :rotation-failed
                                               (err-msg e)))))))))))))))))))

;; =============================================================================
;; HTTP Gateway Relay Client Helpers (/relay/v1/*)
;; =============================================================================

(defn submit-relay-envelope!
  "Submits an envelope (hex string, bytes, or map) to HTTP relay at `relay-url` via fetch. Returns a Promise."
  ([relay-url envelope] (submit-relay-envelope! relay-url envelope nil))
  ([relay-url envelope _opts]
   (js/Promise.
    (fn [resolve _]
      (let [env-hex (cond
                      (fressian/bytes? envelope) (fressian/bytes->hex envelope)
                      (string? envelope) envelope
                      (map? envelope) (try (fressian/bytes->hex (fressian/encode-canonical envelope)) (catch :default _ nil))
                      :else (str envelope))
            req (relay/build-relay-submit-request relay-url env-hex)
            body-str (js/JSON.stringify (clj->js (:body-map req)))]
        (-> (js/fetch (:url req) #js {:method (:method req)
                                      :headers (clj->js (:headers req))
                                      :body body-str})
            (.then (fn [res] (.json res)))
            (.then (fn [data] (resolve (js->clj data :keywordize-keys true))))
            (.catch (fn [err] (resolve {:ok false :error (.-message err)})))))))))

(defn- record-browser-poll-auth-v1-fallback!
  [na path]
  (when (deref-safe na)
    (swap! na update :light-state core-infra/bump-diagnostic-counter :poll-auth-v1-n1-fallback))
  (emit-diagnose-event! na {:reason "poll-auth-v1-n1-fallback"
                            :path (str (or path ""))}))

(defn- run-relay-poll-v2-with-v1-fallback!
  "Shared HTTP relay runner for epoch-bound `poll-v2` requests with single-shot N-1 v1 retry."
  [relay-url pubkey opts fallback-path build-req-fn]
  (js/Promise.
   (fn [resolve _]
     (let [pk-hex (if (fressian/bytes? pubkey) (fressian/bytes->hex pubkey) (str pubkey))
           na (:node-atom opts)
           poll-ep (or (browser/kget opts :poll-epoch :poll_epoch) (when na (browser-synced-epoch na)))
           run-once!
           (fn [force-v1?]
             (let [now-ms (.now js/Date)
                   nonce (if (and (not force-v1?) (:nonce opts))
                           (:nonce opts)
                           (fressian/bytes->hex (crypto/random-bytes 16)))
                   req (build-req-fn
                        pk-hex
                        (cond-> (assoc opts :timestamp-ms now-ms :nonce nonce :force-v1? (boolean force-v1?))
                          poll-ep (assoc :poll-epoch poll-ep)))
                   ep-used (:ep-used req)
                   fetch-opts (cond-> {:method (:method req)
                                       :headers (clj->js (:headers req))}
                                (:body-map req) (assoc :body (js/JSON.stringify (clj->js (:body-map req)))))]
               (-> (js/fetch (:url req) (clj->js fetch-opts))
                   (.then (fn [res]
                            (let [st (gobj/get res "status")]
                              (apply-http-relay-cooldown! na st res relay-url)
                              (-> (.json res)
                                  (.then (fn [data]
                                           {:status st
                                            :ep-used ep-used
                                            :data (js->clj data :keywordize-keys true)}))))))
                   (.catch (fn [err]
                             {:status nil
                              :ep-used ep-used
                              :data {:ok false :error (.-message err)}})))))]
       (-> (run-once! false)
           (.then (fn [{:keys [status ep-used data]}]
                    (if (and ep-used
                             (false? (:ok data))
                             (relay/should-fallback-poll-auth-v1?
                              {:status status
                               :error (:error data)
                               :reason (:reason data)
                               :auth-v2? (boolean (:auth_v2 data))}))
                      (do
                        (record-browser-poll-auth-v1-fallback! na fallback-path)
                        (-> (run-once! true)
                            (.then (fn [r2] (resolve (:data r2))))))
                      (resolve data)))))))))

(defn poll-relay-envelopes!
  "Polls HTTP relay at `relay-url` for envelopes addressed to `pubkey`. Returns a Promise.
   Wave 11A: Signs epoch-bound `poll-v2` (`X-Bitecho-Poll-Epoch`) when synced `:poll-epoch > 0`
   (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry & Rule 5 counter."
  ([relay-url pubkey privkey] (poll-relay-envelopes! relay-url pubkey privkey nil))
  ([relay-url pubkey privkey opts]
   (run-relay-poll-v2-with-v1-fallback!
    relay-url pubkey opts "/relay/v1/poll"
    #(relay/build-relay-poll-request relay-url %1 privkey %2))))

(defn ack-relay-envelopes!
  "Acknowledges envelopes processed up to `up-to-seq` at `relay-url`. Returns a Promise.
   Wave 11A: Signs epoch-bound `poll-v2` (`poll_epoch` / `X-Bitecho-Poll-Epoch`) when synced
   `:poll-epoch > 0` (strictly omitted when unsynced/nil/0), with single-shot narrow N-1 v1 retry."
  ([relay-url pubkey privkey up-to-seq] (ack-relay-envelopes! relay-url pubkey privkey up-to-seq nil))
  ([relay-url pubkey privkey up-to-seq opts]
   (run-relay-poll-v2-with-v1-fallback!
    relay-url pubkey opts "/relay/v1/ack"
    #(relay/build-relay-ack-request relay-url %1 privkey up-to-seq %2))))

(defn- next-wire-rpc-id!
  [prefix]
  (str prefix "-" (.now js/Date) "-"
       (get-in (swap! browser-runtime-atom update-in [:pending-wire-rpcs :next-id] inc)
               [:pending-wire-rpcs :next-id])))

(defn- run-wire-first-or-http!
  "Unified WebRTC-first + counted-fallback HTTP runner shared by `fetch-relay-chain-state!`
   and `query-statusz!`."
  [{:keys [node-atom opts-map choose-fn choose-args build-rpc-req on-wire-data do-http!]}]
  (js/Promise.
   (fn [resolve _]
     (let [open-peers (open-mesh-peer-ids node-atom)
           base-args (assoc choose-args :open-peers open-peers)
           decision (choose-fn base-args)]
       (if (= :wire (:transport decision))
         (let [peer-id (:peer-id decision)
               rpc-req (build-rpc-req)
               fallback! (fn [cause]
                           (do-http! (:diagnose (choose-fn (assoc base-args :relay-only? false :wire-failed? true :cause cause)))
                                     resolve))]
           (-> (send-wire-rpc! node-atom peer-id rpc-req (or (browser/kget opts-map :timeout-ms :timeoutMs) 4000))
               (.then (fn [wres]
                        (if (and (:ok wres) (map? (:data wres)))
                          (on-wire-data peer-id (:data wres) resolve fallback!)
                          (fallback! (or (:error wres) :wire-rpc-failed)))))))
         (do-http! (:diagnose decision) resolve))))))

(defn fetch-relay-chain-state!
  "Queries 2f+1 signed chain-state snapshots respecting transport preference:
   1. When a WebRTC DataChannel is open and `:relay-only?` is not set, sends
      `:rpc-req :chain-state` over the open WebRTC channel (1 RTT aggregated
      signed snapshots, zero HTTP calls).
   2. Only when WebRTC is closed/unavailable or wire RPC fails, emits a counted
      `:diagnose` `:chain-state-http-fallback` and falls back to HTTPS
      `GET <relay-url>/relay/v1/chain-state`.
   3. Always verifies 2f+1 validator quorum signatures fail-closed via
      `hub-sync/verify-chain-state-quorum` before updating `node-atom`."
  ([relay-url] (fetch-relay-chain-state! relay-url nil))
  ([relay-url opts]
   (let [opts-map (opts-obj->clj opts)
         node-atom (or (:node-atom opts-map) (when (and opts (not (map? opts)) (not (object? opts))) opts) @active-node-atom)
         pk (when (deref-safe node-atom)
              (or (ls-get node-atom :pubkey)
                  (when-let [kp (:keypair @node-atom)]
                    (fressian/bytes->hex (:public-key kp)))))
         nonce (or (:nonce opts-map) (str (.now js/Date) "-" (fressian/bytes->hex (crypto/random-bytes 8))))
         cs-req (relay/build-relay-chain-state-request relay-url {:pubkey pk :nonce nonce})
         clean (:clean-base-url cs-req)
         url (:url cs-req)
         relay-only? (boolean (browser/kget opts-map :relay-only? :relayOnly))
         verify-and-apply!
         (fn [resp transport-kw]
           (let [outcome (browser/verify-and-apply-chain-state-response
                          {:node (deref-safe node-atom)
                           :pk pk
                           :nonce nonce
                           :resp resp
                           :transport-kw transport-kw
                           :default-bootstrap default-bootstrap-descriptor
                           :opts-map opts-map})]
             (when (:updated? outcome)
               (swap! node-atom assoc :light-state (:light-state outcome))
               (notify-ui-listeners!))
             (:result outcome)))]
     (run-wire-first-or-http!
      {:node-atom node-atom
       :opts-map opts-map
       :choose-fn browser/choose-chain-state-transport
       :choose-args {:relay-only? relay-only?
                     :preferred-peer-id (browser/relay-url->peer-id clean)}
       :build-rpc-req #(browser/build-chain-state-rpc-req (next-wire-rpc-id! "cs") pk nonce)
       :on-wire-data (fn [_peer-id data resolve fallback!]
                       (let [applied (verify-and-apply! data :wire)]
                         (if (:ok applied)
                           (resolve applied)
                           (fallback! (or (:error applied) :wire-quorum-failed)))))
       :do-http! (fn [diag resolve]
                   (when (and diag node-atom @node-atom)
                     (inc-ls-diag! node-atom (:reason diag)))
                   (-> (js/fetch url #js {:method "GET"})
                       (.then (fn [res]
                                (apply-http-relay-cooldown! node-atom (gobj/get res "status") res clean)
                                (.json res)))
                       (.then (fn [data]
                                (resolve (verify-and-apply! (js->clj data :keywordize-keys true) :http))))
                       (.catch (fn [err] (resolve {:ok false :transport :http :error (.-message err)})))))}))))

(defn query-statusz!
  "Queries `/statusz` for a relay/validator URL or peer ID respecting transport preference:
   1. When a WebRTC DataChannel to the target peer is open (and `:relay-only?` is not set),
      sends `:rpc-req :statusz` over WebRTC (zero HTTP calls).
   2. Otherwise emits a counted `:diagnose` `:statusz-http-fallback` and falls back to
      HTTPS `GET <relay-url>/statusz`. Returns a Promise resolving to a JS object."
  ([relay-url-or-peer] (query-statusz! relay-url-or-peer nil))
  ([relay-url-or-peer opts]
   (let [opts-map (opts-obj->clj opts)
         node-atom (or (:node-atom opts-map) @active-node-atom)
         relay-only? (boolean (browser/kget opts-map :relay-only? :relayOnly))
         target-peer (browser/relay-url->peer-id relay-url-or-peer)
         base-url (browser/resolve-statusz-base-url relay-url-or-peer target-peer)]
     (run-wire-first-or-http!
      {:node-atom node-atom
       :opts-map opts-map
       :choose-fn browser/choose-statusz-transport
       :choose-args {:target-peer-id target-peer :relay-only? relay-only?}
       :build-rpc-req #(browser/build-statusz-rpc-req (next-wire-rpc-id! "stz"))
       :on-wire-data (fn [peer-id data resolve _fallback!]
                       (when (deref-safe node-atom)
                         (swap! node-atom browser/record-browser-peer-env2-cap-from-statusz peer-id data))
                       (res-js resolve (browser/format-statusz-result data "wire" nil)))
       :do-http! (fn [diag resolve]
                   (when (and diag node-atom @node-atom)
                     (swap! node-atom update-in [:light-state :diagnostics]
                            browser/record-statusz-fallback-diagnostic diag))
                   (-> (js/fetch (str base-url "/statusz") #js {:method "GET" :cache "no-store"})
                       (.then (fn [res]
                                (if (.-ok res)
                                  (.json res)
                                  (js/Promise.reject (js/Error. (str "HTTP " (.-status res)))))))
                       (.then (fn [data]
                                (let [m (js->clj data :keywordize-keys true)]
                                  (when (deref-safe node-atom)
                                    (swap! node-atom browser/record-browser-peer-env2-cap-from-statusz (or target-peer base-url) m))
                                  (res-js resolve (browser/format-statusz-result m "http" diag)))))
                       (.catch (fn [err]
                                 (res-js resolve (browser/format-statusz-result
                                                  {:ok false :error (.-message err)}
                                                  "http"
                                                  diag))))))}))))

(defn get-supported-verbs
  "Returns JavaScript array of all canonical supported CLI verbs (Priority 4)."
  []
  (clj->js cli/supported-cli-verbs))

(defn get-state
  "Returns current sanitized browser node state as a JavaScript object (Priority 4)."
  [& [node-atom]]
  (let [na (active-na node-atom)]
    (if (deref-safe na)
      (clj->js (redact-for-js @na))
      nil)))

(defn disconnect-mesh
  "Disconnects active WebRTC DataChannels, RTCPeerConnections, P2P channels, redial/keepalive
   timers, auto-sync, and relay polling WITHOUT clearing the unlocked identity or persisted
   light-state so the user can cleanly toggle Disconnect Node <-> Connect Node (Wave 13A)."
  [& [node-atom]]
  (let [na (active-na node-atom)
        mark-disconnected! #(when (deref-safe na)
                              (swap! na (fn [curr]
                                          (-> (merge curr %)
                                              (assoc :user-disconnected? true :relay-fallback-active? false)
                                              (assoc-in [:conn :phase] :closed)
                                              (update-in [:light-state :sessions] browser/disconnect-sessions-p2p)
                                              (update :sessions browser/disconnect-sessions-p2p)))))]
    (mark-disconnected! nil)
    (teardown-all-mesh-and-p2p! na "user-disconnect")
    (when (mark-disconnected! {:active-channels {} :relay-poll-timer nil})
      (notify-ui-listeners!)
      #js {:ok true :disconnected true})))

(defn stop-node
  "Stops active browser node, closing ALL WebRTC DataChannels and RTCPeerConnections (mesh + P2P),
   cancelling all timers, releasing tab lock, and clearing state (Wave 13A)."
  [& [node-atom]]
  (let [na (active-na node-atom)]
    (teardown-all-mesh-and-p2p! na "stop-node")
    (release-browser-tab-lock! na)
    (when (deref-safe na)
      (reset! na nil)
      (when (= na @active-node-atom)
        (reset! active-node-atom nil))
      (notify-ui-listeners!)
      #js {:ok true :stopped true})))

(defn- record-verified-app-pointer!
  "Records a cryptographically verified pointer (`data/verify-pointer :ok? true`) in
   `browser-runtime-atom` `:verified-app-pointers` (bounded FIFO max 64 entries, Axiom M2 / L1)."
  [authority path cid]
  (let [eff-cid (when (string? cid) (str/lower-case (str/trim cid)))]
    (when (and (string? authority) (not (str/blank? authority))
               (string? path) (not (str/blank? path))
               (string? eff-cid) (re-matches #"[a-f0-9]{64}" eff-cid))
      (let [app-origin (str "bitecho-app://" authority "/" path)
            k [app-origin eff-cid]]
        (swap! browser-runtime-atom
               (fn [rt]
                 (let [order0 (vec (remove #(= % k) (:verified-app-pointers-order rt [])))
                       order1 (conj order0 k)
                       evict-k (when (> (count order1) 64) (first order1))
                       order2 (if evict-k (subvec order1 1) order1)
                       m0 (:verified-app-pointers rt {})
                       m1 (cond-> (assoc m0 k {:authority authority
                                               :path path
                                               :target-cid eff-cid
                                               :sig-ok? true})
                            evict-k (dissoc evict-k))]
                   (assoc rt
                          :verified-app-pointers m1
                          :verified-app-pointers-order order2))))))))

(declare fetch-remote-artifact-fallback!)
(declare execute-http-post-directory!)
(declare fetch-remote-directory-fallback!)
(declare execute-tracker-live-fold!)

(defn- read-meta-content
  [meta-name]
  (when (and (exists? js/document) (some? (.-querySelector js/document)))
    (when-let [el (.querySelector js/document (str "meta[name=\"" meta-name "\"]"))]
      (let [v (.getAttribute el "content")]
        (when (ln-shared/non-blank-str? v)
          (str/trim v))))))

(defn- safe-same-origin-script-src
  [raw-src]
  (let [cand (or (some-> raw-src str str/trim not-empty) "/app/bitecho-sci.js")]
    (if (and (str/starts-with? cand "/")
             (not (str/starts-with? cand "//"))
             (not (re-find #"[\\\s\u0000-\u001f\u007f]" cand)))
      cand
      "/app/bitecho-sci.js")))

(defn ensure-sci-loaded!
  "Lazy-loads the split SCI + Edamame module (`/app/bitecho-sci.js`) on demand under
   strict `'self'` CSP + mandatory SHA-256/384/512 SRI (`<meta name=\"bitecho-sci-sri\">`).
   Idempotent and fail-closed (`missing-sci-sri`, `invalid-sci-sri`, or
   `sci-runtime-not-loaded`) when DOM loading is unavailable or SRI metadata is
   missing/invalid."
  ([] (ensure-sci-loaded! nil))
  ([_]
   (cond
     (puzzle-ops/sci-loaded?)
     (js/Promise.resolve #js {"ok" true "loaded" true})

     (or (not (exists? js/document)) (nil? (.-head js/document)))
     (js/Promise.resolve #js {"ok" false "error" "sci-runtime-not-loaded"})

     :else
     (let [raw-sri (read-meta-content "bitecho-sci-sri")]
       (cond
         (or (nil? raw-sri) (str/blank? raw-sri))
         (js/Promise.resolve #js {"ok" false "error" "missing-sci-sri"})

         (not (re-matches #"^sha(?:256|384|512)-[A-Za-z0-9+/=]+$" raw-sri))
         (js/Promise.resolve #js {"ok" false "error" "invalid-sci-sri"})

         :else
         (or (:sci-load-promise @browser-runtime-atom)
             (let [src (safe-same-origin-script-src (read-meta-content "bitecho-sci-src"))
                   p (js/Promise.
                      (fn [resolve _]
                        (try
                          (let [script (.createElement js/document "script")]
                            (set! (.-src script) src)
                            (set! (.-crossOrigin script) "anonymous")
                            (set! (.-integrity script) raw-sri)
                            (set! (.-onload script)
                                  (fn []
                                    (if (puzzle-ops/sci-loaded?)
                                      (resolve #js {"ok" true "loaded" true})
                                      (do
                                        (swap! browser-runtime-atom assoc :sci-load-promise nil)
                                        (resolve #js {"ok" false "error" "sci-runtime-not-loaded"})))))
                            (set! (.-onerror script)
                                  (fn [_]
                                    (swap! browser-runtime-atom assoc :sci-load-promise nil)
                                    (resolve #js {"ok" false "error" "sci-runtime-load-failed"})))
                            (.appendChild (.-head js/document) script))
                          (catch :default _
                            (swap! browser-runtime-atom assoc :sci-load-promise nil)
                            (resolve #js {"ok" false "error" "sci-runtime-load-failed"})))))]
               (swap! browser-runtime-atom assoc :sci-load-promise p)
               p)))))))

(def ^:private allowed-statusz-peers
  #{"ns1" "ns2" "ns3" "node1" "node2" "node3"})

(defn- execute-ctl-statusz!
  [input-clj resolve]
  (let [parsed-cli (cli/parse-cli-command input-clj)
        cm (cond
             (map? input-clj) input-clj
             (:ok? parsed-cli) (:cmd-map parsed-cli)
             :else {})
        bad-url-val (some (fn [k]
                            (let [v (or (get cm k) (get cm (keyword k)))]
                              (when (and (some? v) (not (str/blank? (str v))))
                                (str v))))
                          ["url" "relay_url" "relay-url" "relay"])
        peer-arg (or (browser/kget cm "peer" :peer) "ns1")
        peer-norm (str/lower-case (str/trim (str peer-arg)))
        raw-tms (browser/kget cm "timeout_ms" :timeout_ms :timeout-ms)
        clamped-tms (statusz-dashboard/clamp-statusz-timeout-ms raw-tms)
        q-opts (cond-> {:timeout-ms clamped-tms}
                 (or (true? (get cm "relay_only"))
                     (true? (:relay_only cm))
                     (true? (:relay-only cm)))
                 (assoc :relay-only? true))]
    (cond
      (or (some? bad-url-val)
          (not (or (contains? allowed-statusz-peers peer-norm)
                   (contains? #{"all" "fleet"} peer-norm))))
      (res-js resolve {:ok false
                       :cmd "statusz"
                       :peer (or bad-url-val (str peer-arg))
                       :error "invalid-statusz-peer"})

      (contains? #{"all" "fleet"} peer-norm)
      (let [targets ["ns1" "ns2" "ns3"]]
        (-> (js/Promise.all
             (clj->js (mapv #(query-statusz! % q-opts) targets)))
            (.then (fn [arr]
                     (let [nodes (mapv (fn [idx r] (format-statusz-node-entry (nth targets idx) r))
                                       (range (count targets))
                                       (array-seq arr))
                           fleet-sum (statusz-dashboard/summarize-fleet-telemetry
                                      (mapv (fn [n] [(:peer n) n]) nodes))]
                       (res-js resolve {:ok true
                                        :cmd "statusz"
                                        :fleet true
                                        :nodes nodes
                                        :summary (:summary fleet-sum)
                                        :alerts (:alerts fleet-sum)}))))))

      :else
      (-> (query-statusz! peer-norm q-opts)
          (.then (fn [res-js]
                   (res-js resolve (assoc (format-statusz-node-entry peer-norm res-js)
                                          :cmd "statusz"))))))))

(defn- commit-exec-cli-state!
  "Commits an exec/dispatch CLI result state onto `node-atom`, executes optional cache
   effects, routes `:net-envelopes`, dials `:p2p-dial`, persists, and notifies UI."
  ([node-atom exec-res] (commit-exec-cli-state! node-atom exec-res false))
  ([node-atom exec-res hydrated-from-cache?]
   (when (:state exec-res)
     (let [next-node (if hydrated-from-cache?
                       (update (:state exec-res) :light-state #(cache/prune-inline-hot-blobs % 0))
                       (:state exec-res))]
       (reset! node-atom next-node)
       (when (seq (:cache-effects exec-res))
         (browser/execute-browser-cache-effects! (:cache-effects exec-res) node-atom))
       (when (seq (:net-envelopes exec-res))
         (doseq [env (:net-envelopes exec-res)]
           (route-browser-envelope! node-atom env)))
       (when-let [dial-info (:p2p-dial exec-res)]
         (dial-browser-p2p-peer! node-atom dial-info))
       (persist-node-state! @node-atom)
       (notify-ui-listeners!)))))

(declare execute-http-post-directory! fetch-remote-directory-fallback! fetch-remote-artifact-fallback!)

(defn- dispatch-cli-http-effects!
  [node-atom exec-res resp cmd-map verb resolve {:keys [local-only? check-conflicting? record-ptr?]}]
  (let [dir-eff (first (filter #(= :http/post-directory (:effect %)) (:effects exec-res)))]
    (cond
      dir-eff
      (execute-http-post-directory! node-atom dir-eff exec-res cmd-map resolve)

      (and (= "directory-lookup" (:cmd exec-res))
           (not (true? (get resp "ok")))
           (exists? js/fetch)
           (not local-only?))
      (fetch-remote-directory-fallback! node-atom cmd-map resp resolve)

      (and (= "artifact-get" verb)
           (not (true? (get resp "ok")))
           (or (not check-conflicting?) (not= "conflicting-artifact-targets" (get resp "error")))
           (exists? js/fetch)
           (not (get cmd-map "local_only")))
      (fetch-remote-artifact-fallback! node-atom cmd-map resp resolve)

      :else
      (do
        (when (and record-ptr?
                   (= "artifact-get" verb)
                   (true? (get resp "ok"))
                   (true? (get resp "signature_verified")))
          (record-verified-app-pointer! (get resp "authority") (get resp "path") (get resp "cid")))
        (res-js resolve resp)))))

(defn ctl
  "Executes a CLI command string, token vector, or map against the browser node.
   Returns a Promise resolving to the JSON response map (Priority 4)."
  [cmd-or-args & [opts]]
  (js/Promise.
   (fn [resolve _reject]
     (let [opts-clj (if (map? opts) opts (if opts (js->clj opts :keywordize-keys true) {}))
           node-atom (or (:node-atom opts-clj) @active-node-atom)]
       (if-not (deref-safe node-atom)
         (resolve #js {:ok false :error "node-not-initialized"})
         (let [priv (or (get-in @node-atom [:keypair :private-key])
                        (:privkey-bytes @anchor-state-atom))
               input-clj (cond
                           (string? cmd-or-args) cmd-or-args
                           (vector? cmd-or-args) cmd-or-args
                           (sequential? cmd-or-args) (vec cmd-or-args)
                           (map? cmd-or-args) cmd-or-args
                           :else (js->clj cmd-or-args))
               status-cmd? (or (= input-clj "status")
                               (= (get input-clj "cmd") "status")
                               (= (:cmd input-clj) "status")
                               (let [p (cli/parse-cli-command input-clj)]
                                 (and (:ok? p) (= "status" (:verb p)))))
               statusz-cmd? (or (= input-clj "statusz")
                                (= (get input-clj "cmd") "statusz")
                                (= (:cmd input-clj) "statusz")
                                (let [p (cli/parse-cli-command input-clj)]
                                  (and (:ok? p) (= "statusz" (:verb p)))))
               live-fold-cmd? (or (= input-clj "tracker-live-fold")
                                  (= (get input-clj "cmd") "tracker-live-fold")
                                  (= (:cmd input-clj) "tracker-live-fold"))]
           (cond
             status-cmd?
             (resolve (get-status node-atom))

             statusz-cmd?
             (execute-ctl-statusz! input-clj resolve)

             live-fold-cmd?
             (execute-tracker-live-fold! node-atom input-clj resolve)

             :else
             (let [parsed-cli (cli/parse-cli-command input-clj)
                   eff-verb (when (:ok? parsed-cli) (:verb parsed-cli))
                   cmd-map (when (:ok? parsed-cli) (:cmd-map parsed-cli))
                   read-blob-cmd? (contains? #{"storage-get" "artifact-get"} eff-verb)
                   finish-exec!
                   (fn [node-snap hydrated-from-cache?]
                     (let [exec-res (browser/exec-browser-cli node-snap input-clj priv)
                           resp (browser/annotate-browser-keystore-error
                                 (:response exec-res)
                                 (detect-browser-keystore-tier node-snap))]
                       (commit-exec-cli-state! node-atom exec-res hydrated-from-cache?)
                       (dispatch-cli-http-effects!
                        node-atom exec-res resp cmd-map eff-verb resolve
                        {:local-only? (or (browser/kget cmd-map "local_only" "local-only") (:local-only (:opts parsed-cli)) (get-in parsed-cli [:opts "local-only"]) (get-in parsed-cli [:opts "local_only"]))
                         :check-conflicting? true :record-ptr? true})))
                   dispatch-after-sci!
                   (fn []
                     ;; BIP-025 F7: Read-through hydration from IDB "bitecho-blob-cache" on storage-get / artifact-get hot miss.
                     (if-let [target-cid (and read-blob-cmd?
                                              (cache/resolve-read-target-cid (ls-of node-atom) eff-verb cmd-map))]
                       (browser/hydrate-browser-cache-blob!
                        target-cid
                        node-atom
                        (fn [hyd]
                          (let [base-snap @node-atom
                                snap-for-read (if (:ok? hyd)
                                                (update base-snap :light-state #(cache/inject-hydrated-blob % target-cid (:blob hyd)))
                                                base-snap)]
                            (finish-exec! snap-for-read (true? (:ok? hyd))))))
                       (finish-exec! @node-atom false)))]
               (if (and (puzzle-ops/command-requires-sci? eff-verb cmd-map)
                        (not (puzzle-ops/sci-loaded?)))
                 (-> (ensure-sci-loaded!)
                     (.then (fn [lr]
                              (if (true? (gobj/get lr "ok"))
                                (dispatch-after-sci!)
                                (resolve lr)))))
                 (dispatch-after-sci!))))))))))

(defn- run-browser-governance-cmd!
  [cmd-map]
  (let [na @active-node-atom]
    (if-not (deref-safe na)
      (simple-js-error "no-active-node")
      (let [node @na
            privkey (active-privkey node)]
        (if-not privkey
          (simple-js-error "hardware-unlock-required")
          (let [cmd-res (hub-dispatch/handle-command (:light-state node) cmd-map privkey)
                new-st (:state cmd-res)
                out-envs (:net-envelopes cmd-res)
                resp (:response cmd-res)]
            (swap! na assoc :light-state new-st)
            (when (seq (:cache-effects cmd-res))
              (browser/execute-browser-cache-effects! (:cache-effects cmd-res) na))
            (doseq [env out-envs]
              (route-browser-envelope! na env))
            (persist-na! na)
            (notify-ui-listeners!)
            (clj->js resp)))))))

(defn submit-bip-cmd
  "Submits a Sociocratic BIP proposal from the browser light-node (BIP-006 Part 2)."
  ([bip-id title]
   (submit-bip-cmd bip-id title nil nil))
  ([bip-id title spec-edn]
   (submit-bip-cmd bip-id title spec-edn nil))
  ([bip-id title spec-edn subnet-id]
   (let [default-spec (pr-str
                       {:human-anchor-sunset "2027-06-30"
                        :jurisdiction-map {:machine-enforced [:invariant-diff-4-fields :oracle-receipts-4-gates :tri-circle-quorum :counterexample-veto :scheduled-epoch-activation]
                                           :review-loop-enforced [:architectural-simplicity :sans-io-boundary-discipline :cross-network-reset-hygiene :outsider-circle-admission]
                                           :foundation-legal-seat "Zug, Switzerland"
                                           :dispute-resolution "Sociocratic Circle Double-Linked Consent"}
                        :invariant-diff {:defspec-vars ["prop-mcp-jsonrpc-framing-and-9-tool-dispatch"]
                                         :seed 1794853200
                                         :sans-io-pure? true
                                         :diagnose-coverage? true
                                         :co-committed-spec-and-flags? true}
                        :oracle-receipts {:four-way-golden-oracle {:passed? true :seed 1794853200 :tests 700 :assertions 6500 :executed-at 1794853200000}
                                          :vopr-jepsen-non-vacuity {:passed? true :seed 1794853200 :scenarios-passed 29 :executed-at 1794853200000}
                                          :deterministic-bundle-sha256 "2c8d97181c6c98edae9defc47a64ede4b9ee6a2212913aca6cff7edad7bba62c"
                                          :bwrap-civilization-regression {:passed? true
                                                                          :browser-bundle-sha256 "99005965d85d07d3e125405ce93fc6c25c64cae0b908d58c5288a421c50e13b0"
                                                                          :executed-at 1794853200000}}})
         eff-spec (if (ln-shared/non-blank-str? spec-edn)
                    spec-edn
                    default-spec)]
     (run-browser-governance-cmd!
      {"cmd" "bip-submit"
       "bip_id" (str (or bip-id "BIP-006"))
       "title" (str (or title bip-id "BIP-006"))
       "spec_edn" eff-spec
       "subnet_id" (effective-dev-subnet subnet-id)}))))

(defn consent-bip-cmd
  "Signs and broadcasts a Tri-Circle Sociocratic consent response for a BIP from the browser light-node (BIP-006 Part 2)."
  ([bip-id]
   (consent-bip-cmd bip-id "anchor-agent-users" nil nil))
  ([bip-id circle]
   (consent-bip-cmd bip-id circle nil nil))
  ([bip-id circle subnet-id]
   (consent-bip-cmd bip-id circle subnet-id nil))
  ([bip-id circle subnet-id comment]
   (run-browser-governance-cmd!
    (cond-> {"cmd" "bip-consent"
             "bip_id" (str (or bip-id "BIP-006"))
             "circle" (str (or circle "anchor-agent-users"))
             "subnet_id" (effective-dev-subnet subnet-id)}
      (ln-shared/non-blank-str? comment)
      (assoc "comment" comment)))))

(defn object-bip-cmd
  "Signs and broadcasts a reproducible counterexample objection for a BIP from the browser light-node (BIP-006 Part 2)."
  ([bip-id circle counterexample-edn]
   (object-bip-cmd bip-id circle counterexample-edn nil))
  ([bip-id circle counterexample-edn subnet-id]
   (run-browser-governance-cmd!
    {"cmd" "bip-object"
     "bip_id" (str (or bip-id "BIP-006"))
     "circle" (str (or circle "anchor-agent-users"))
     "counterexample_edn" (str (or counterexample-edn "{:type :vopr-seed :seed 1 :failing-invariant :INV-1}"))
     "subnet_id" (effective-dev-subnet subnet-id)})))

(defn get-bip-status-cmd
  "Queries local Tri-Circle ratification status for a BIP in the browser light-node (BIP-006 Part 2)."
  ([bip-id]
   (get-bip-status-cmd bip-id nil))
  ([bip-id subnet-id]
   (let [na @active-node-atom]
     (if-not (deref-safe na)
       (simple-js-error "no-active-node")
       (let [node @na
             privkey (get-in node [:keypair :private-key])
             cmd-res (hub-dispatch/handle-command
                      (:light-state node)
                      {"cmd" "bip-status"
                       "bip_id" (str (or bip-id "BIP-006"))
                       "subnet_id" (effective-dev-subnet subnet-id)}
                      privkey)]
         (clj->js (:response cmd-res)))))))

(defn claim-hardware-key-faucet!
  "Requests a WebAuthn challenge from `/faucet/v1/challenge` and submits a Hardware-Key Sponsored
   Faucet claim (`1,000,000 ECH` drip) to `/faucet/v1/claim` (BIP-006 Part 2 & Part 3).
   Returns a Promise resolving to the claim response object."
  ([] (claim-hardware-key-faucet! nil))
  ([opts]
   (js/Promise.
    (fn [resolve _reject]
      (let [na @active-node-atom
            plan (browser/plan-hardware-faucet-claim
                  (or (js-opts->map opts) {})
                  (when na (ls-of na))
                  (when @anchor-state-atom (:anchor-pubkey @anchor-state-atom))
                  default-petnames)]
        (if-not (:ok? plan)
          (resolve #js {:ok false :error (:error plan)})
          (let [{:keys [local-pk claimant-pk cred-seed net-uri base-url]} plan]
            (-> (js/fetch (str base-url "/faucet/v1/challenge?network_uri=" (js/encodeURIComponent net-uri))
                          #js {:method "GET"})
                (.then #(.json %))
                (.then (fn [ch-data]
                         (let [ch-map (js->clj ch-data :keywordize-keys true)
                               nonce (get-in ch-map [:challenge :nonce])]
                           (if-not (ln-shared/non-blank-str? nonce)
                             (res-js resolve {:ok false :error "challenge-fetch-failed" :response ch-map})
                             (-> (js/fetch (str base-url "/faucet/v1/claim")
                                           #js {:method "POST"
                                                :headers #js {"Content-Type" "application/json"}
                                                :body (js/JSON.stringify
                                                       #js {:nonce nonce :credential_id_hash cred-seed
                                                            :claimant_pubkey claimant-pk :network_uri net-uri
                                                            :authenticator_verified true})})
                                 (.then #(.json %))
                                 (.then (fn [claim-data]
                                          (let [c-map (js->clj claim-data :keywordize-keys true)
                                                amt (long (or (get-in c-map [:transfer_intent :amount]) 1000000))]
                                            (when (and (:ok c-map) na (= claimant-pk local-pk))
                                              (swap! na #(-> %
                                                             (update-in [:light-state :account :balance] (fn [b] (+ (long (or b 0)) amt)))
                                                             (update-in [:light-state :account :spendable] (fn [s] (+ (long (or s 0)) amt)))))
                                              (persist-na! na)
                                              (notify-ui-listeners!))
                                            (res-js resolve c-map)))))))))
                (.catch #(resolve #js {:ok false :error (or (.-message %) "faucet-request-failed")}))))))))))

(defn exec-command
  "JS-friendly alias for ctl (Priority 4)."
  [cmd-or-args & [opts]]
  (ctl cmd-or-args opts))

(defn start-browser-auto-updater!
  "P-UPD-1 / D40.2: Starts a browser pointer-driven self-update watcher backed by pure
   `deploy/reduce-light-update-tick` (`:artifact-role :browser`). Verifies pointer authority,
   monotonic version, and SHA-256 == CID via async `js/fetch`, invoking `onUpdateReady` and
   optionally reloading the window when `autoReload` is true."
  [js-opts]
  (let [opts (opts-obj->clj js-opts)
        pointer-url (:pointerUrl opts)
        crl-url (:crlUrl opts)
        poll-ms (max 5000 (long (or (:pollIntervalMs opts) 60000)))
        on-ready (when (and js-opts (fn? (.-onUpdateReady js-opts))) (.-onUpdateReady js-opts))
        auto-reload? (boolean (:autoReload opts))
        policy-storage-key "bitecho:updater-policy:v1"
        persisted-pol (when-let [raw (safe-local-storage-get policy-storage-key)]
                        (try
                          (or (deploy/parse-persisted-updater-policy (edn/read-string raw))
                              {:corrupt-fields [:unparseable]})
                          (catch :default _ {:corrupt-fields [:read-error]})))
        get-epoch-fn (when (and js-opts (fn? (.-getCurrentEpoch js-opts))) (.-getCurrentEpoch js-opts))
        read-cur-epoch (fn []
                         (let [ep (if get-epoch-fn
                                    (try (get-epoch-fn) (catch :default _ nil))
                                    (:currentEpoch opts))]
                           (when (and (integer? ep) (pos? ep)) ep)))
        opt (fn [k1 k2] (or (get opts k1) (get opts k2)))
        tr-app-rel (opt :appRelease :app-release)
        tr-manifest-opt (opt :trustedRootManifest :trusted-root-manifest)
        tr-digest-opt (opt :trustedRootDigest :trusted-root-digest)
        tr-gen-opt (opt :releaseGeneration :release-generation)
        tr-rel-cid (opt :appReleaseCid :app-release-cid)
        tr-comm-ops (opt :commercialOperators :commercial-operators)
        tr-lkg-cid (opt :lkgReleaseCid :lkg-release-cid)
        tr-allow-ovr? (boolean (opt :allowUnpinnedTrustedRootOverride :allow-unpinned-override?))
        bundled-manifest (or tr-manifest-opt
                             (:manifest (state-root/extract-bundle-trusted-root-manifest state-root/bundled-trusted-root-wire)))
        boot-tr (if (or tr-app-rel tr-digest-opt tr-gen-opt tr-rel-cid)
                  (state-root/verify-app-release-bound-trust-root
                   nil
                   (or tr-app-rel
                       (cond-> {}
                         tr-rel-cid (assoc :release-cid tr-rel-cid)
                         tr-digest-opt (assoc :trusted-root-digest tr-digest-opt)
                         (some? tr-gen-opt) (assoc :release-generation tr-gen-opt)))
                   bundled-manifest
                   {:mode :boot
                    :expected-release-cid tr-rel-cid
                    :commercial-operators tr-comm-ops
                    :require-bound? (boolean (or tr-digest-opt (some? tr-gen-opt)))})
                  (state-root/verify-boot-trusted-root
                   bundled-manifest
                   (cond-> {:source (if tr-manifest-opt :config :bundled)
                            :has-lkg? (boolean (or tr-lkg-cid (:currentCid opts)))
                            :allow-unpinned-override? tr-allow-ovr?}
                     tr-comm-ops (assoc :commercial-operators tr-comm-ops))))
        opt-cfg (reduce (fn [m [src-k dst-k xf]]
                          (if-some [v (get opts src-k)] (assoc m dst-k (xf v)) m))
                        (cond-> {:node-id "browser" :artifact-role :browser :current-version config/version
                                 :current-cid (:currentCid opts) :pointer-url pointer-url
                                 :pinned-version (:pinVersion opts) :trusted-deploy-authorities (:trustedAuthorities opts)
                                 :poll-interval-ms poll-ms}
                          (ln-shared/non-blank-str? crl-url) (assoc :crl-url crl-url)
                          (seq (:revokedAuthorities opts)) (assoc :revoked-deploy-authorities (set (:revokedAuthorities opts)))
                          (some? persisted-pol) (assoc :persisted-policy persisted-pol))
                        [[:requirePqcIdentity :require-pqc-identity? boolean]
                         [:enforceDeployQuorum :enforce-deploy-quorum? boolean]
                         [:deployChannel :deploy-channel identity]
                         [:deployGraceUntilEpoch :deploy-grace-until-epoch identity]
                         [:maxConfigSeqFloorJump :max-config-seq-floor-jump identity]
                         [:minConfigSeqFloor :min-config-seq-floor identity]])
        st0 (cond-> (deploy/init-light-updater-state opt-cfg)
              (:ok? boot-tr)
              (assoc :active-trusted-root (:manifest boot-tr)
                     :verified-trust-root-digest (:digest boot-tr)
                     :verified-release-generation (:release-generation boot-tr)
                     :verified-app-release-cid (:app-release-cid boot-tr))
              (not (:ok? boot-tr))
              ((fn [s]
                 (let [ek (or (:error boot-tr) :trusted-root-manifest-unavailable)]
                   (-> s (assoc :phase :blocked :last-error ek)
                       (update-in [:diagnostics :dropped] inc0)
                       (update-in [:diagnostics :causes ek] inc0))))))
        _ (swap! browser-runtime-atom assoc :updater st0)]
    (when (:ok? boot-tr)
      (let [updater-io
            {:pointer-url pointer-url
             :trusted-deploy-authorities (:trustedAuthorities opts)
             :read-epoch read-cur-epoch
             :fetch-http! (fn [url _ cb]
                            (if (and url (exists? js/fetch))
                              (-> (js/fetch url #js {:cache "no-store"})
                                  (.then (fn [resp]
                                           (if-not (.-ok resp)
                                             (cb {:ok? false :status (.-status resp)})
                                             (if (fn? (.-arrayBuffer resp))
                                               (.then (.arrayBuffer resp) #(cb {:ok? true :status (.-status resp) :bytes (js/Uint8Array. %)}))
                                               (.then (.text resp) #(cb {:ok? true :status (.-status resp) :bytes (fressian/utf8->bytes %)}))))))
                                  (.catch #(cb {:ok? false :status 0 :error (str %)})))
                              (cb {:ok? false :status 0 :error "fetch-unavailable"})))
             :persist-policy!
             (fn [pol]
               (let [res (safe-local-storage-set! policy-storage-key (pr-str pol))]
                 (when (not= :ok res)
                   (let [err-kw (if (= :failed res) :persist-updater-policy-failed :persist-updater-policy-unavailable)]
                     (swap! browser-runtime-atom update :updater
                            #(-> % (assoc :last-error err-kw) (update-in [:diagnostics :causes err-kw] inc0)))))))
             :stage-bundle!
             (fn [eff]
               (swap! browser-runtime-atom assoc-in [:updater :staged-bundle]
                      {:cid (:cid eff) :bytes (:bytes eff) :target-version (:target-version eff)}))
             :restore-lkg!
             (fn [_] (swap! browser-runtime-atom update :updater dissoc :staged-bundle))
             :atomic-swap!
             (fn [eff dispatch!]
               (let [gen (:generation eff)
                     cid (:cid eff)
                     u0 (:updater @browser-runtime-atom)
                     pending (:pending-update u0)
                     staged (:staged-bundle u0)
                     active-tr (or (:active-trusted-root u0) state-root/bundled-trusted-root-manifest)
                     ptr (:pointer pending)
                     inc-rel (or (browser/kget ptr :app-release :appRelease) (browser/kget opts :app-release :appRelease) ptr)
                     inc-carrier (or (:bytes staged) (browser/kget ptr :trusted-root-manifest :trusted-root-anchors))
                     exp-rel-cid (or (browser/kget ptr :app-release-cid :appReleaseCid) (browser/kget opts :app-release-cid :appReleaseCid))
                     bound? (or (browser/kget inc-rel :trusted-root-digest "trusted_root_digest" :release-generation "release_generation") exp-rel-cid)
                     pupd-res (if bound?
                                (state-root/verify-app-release-bound-trust-root
                                 active-tr inc-rel inc-carrier
                                 (cond-> {:mode :pupd1} exp-rel-cid (assoc :expected-release-cid exp-rel-cid)))
                                (state-root/plan-pupd1-pre-swap-trust-root-check active-tr inc-carrier {}))]
                 (if-not (:ok? pupd-res)
                   (let [err-k (or (:error pupd-res) :pupd1-trust-root-mismatch)]
                     (swap! browser-runtime-atom update :updater
                            #(-> % (dissoc :staged-bundle) (assoc :last-error err-k)
                                 (update-in [:diagnostics :dropped] inc0)
                                 (update-in [:diagnostics :causes err-k] inc0)))
                     (dispatch! {:type :health-check-result :healthy? false :generation gen}))
                   (do
                     (swap! browser-runtime-atom update :updater
                            (fn [u]
                              (cond-> (assoc u :active-trusted-root (:manifest pupd-res))
                                (:app-release-cid pupd-res) (assoc :verified-app-release-cid (:app-release-cid pupd-res))
                                (:trusted-root-digest pupd-res) (assoc :verified-trust-root-digest (:trusted-root-digest pupd-res))
                                (:release-generation pupd-res) (assoc :verified-release-generation (:release-generation pupd-res)))))
                     (when on-ready
                       (try (on-ready (clj->js {:version (:target-version pending) :cid cid
                                                :releaseGeneration (:release-generation pupd-res)
                                                :trustedRootDigest (:digest pupd-res)}))
                            (catch :default _ nil)))
                     (when (and auto-reload? (exists? js/window) (.-location js/window))
                       (.reload (.-location js/window)))))))}
            dispatch!
            (fn dispatch! [ev]
              (doseq [eff (server-shared/step-atom-in! browser-runtime-atom [:updater] #(deploy/reduce-light-update-tick % ev))]
                (deploy/dispatch-updater-effect! eff updater-io dispatch!)))
            t0 (js/setTimeout #(dispatch! {:type :poll-tick}) 5000)
            iv (js/setInterval #(dispatch! {:type :poll-tick}) poll-ms)]
        (fn []
          (js/clearTimeout t0)
          (js/clearInterval iv)))
      (fn [] nil))))

(defn grant-peer-rpc
  "Grants an ephemeral in-memory BIP-053 peer-RPC policy for `peer` (auto-revoked on reload,
   TTL clamped to <= 3600000 ms, tier clamped to `readonly` or `browser-diag`)."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)
        raw-tier (str/lower-case (str (or (browser/kget m :tier :sciTier) "readonly")))
        safe-tier (if (= raw-tier "browser-diag") "browser-diag" "readonly")
        raw-ttl (browser/kget m :ttlMs :ttl_ms)
        parsed-ttl (cond
                     (number? raw-ttl) (long raw-ttl)
                     (ln-shared/non-blank-str? raw-ttl)
                     (let [n (js/parseInt (str/trim raw-ttl) 10)]
                       (if (js/isNaN n) 900000 (long n)))
                     :else 900000)
        ttl-ms (max 1000 (min 3600000 parsed-ttl))
        allow (or (:allow m) "status,peers,diagnostics,epoch,subnets,sci-eval")
        allow-str (if (sequential? allow) (str/join "," (map name allow)) (str allow))]
    (exec-command #js {"cmd" "rpc-policy"
                       "peer" (str (or (:peer m) ""))
                       "allow" allow-str
                       "tier" safe-tier
                       "ttl_ms" ttl-ms
                       "now_ms" (.now js/Date)})))

(defn revoke-peer-rpc
  "Revokes an ephemeral in-memory BIP-053 peer-RPC grant for `peer`."
  [peer]
  (exec-command #js {"cmd" "rpc-policy"
                     "peer" (str (or peer ""))
                     "revoke" true}))

(defn list-peer-rpc-grants
  "Returns the current ephemeral in-memory BIP-053 peer-RPC policy and diagnostics."
  []
  (exec-command #js {"cmd" "rpc-policy"}))

(defn- build-peer-rpc-cmd-map
  [base-map m]
  (let [sid (browser/kget m :sessionId :session_id)
        rid (browser/kget m :reqId :req_id)]
    (cond-> (assoc base-map "now_ms" (.now js/Date))
      sid (assoc "session_id" sid) (:peer m) (assoc "peer" (:peer m)) rid (assoc "req_id" rid))))

(defn send-peer-rpc
  "Sends an authenticated E2EE BIP-053 `:peer-rpc-req` over an open session."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)]
    (exec-command (clj->js (cond-> (build-peer-rpc-cmd-map {"cmd" "rpc"} m)
                             (:op m) (assoc "op" (name (:op m)))
                             (:expr m) (assoc "expr" (:expr m))
                             (some? (:payload m)) (assoc "payload" (:payload m)))))))

(defn eval-peer-repl
  "Sends an authenticated E2EE BIP-053 `:sci-eval` request over an open session."
  [opts]
  (let [m (js->clj opts :keywordize-keys true)]
    (exec-command (clj->js (build-peer-rpc-cmd-map {"cmd" "repl" "expr" (str (or (:expr m) ""))} m)))))

(defn handle-peer-rpc-sci-request!
  "Lazy-loads `/app/bitecho-sci.js` under CSP+SRI ONLY when an authorized browser `:sci-eval`
   request arrives, evaluates it against a sanitized snapshot, and sends `:peer-rpc-res`."
  [req-evt]
  (let [m (if (map? req-evt) req-evt (js->clj req-evt))
        sid (get m "session_id")
        req-id (get m "req_id")
        expr (get m "expr")
        tier-str (str/lower-case (str (or (get m "tier") "readonly")))
        tier (if (= tier-str "browser-diag") :browser-diag :readonly)
        bounds (get m "bounds")]
    (-> (ensure-sci-loaded!)
        (.then (fn [load-res]
                 (let [loaded? (and load-res (true? (gobj/get load-res "ok")))
                       na @active-node-atom
                       node (when na (if (map? na) na @na))
                       ls (or (:light-state node) node {})
                       snap (hub-ops/build-peer-rpc-snapshot ls)
                       eval-res (if loaded?
                                  (puzzle-ops/eval-repl {:expr expr
                                                         :tier tier
                                                         :snapshot snap
                                                         :bounds bounds})
                                  {:ok? false :error :sci-runtime-not-loaded})]
                   (exec-command (clj->js (cond-> {"cmd" "rpc-respond"
                                                   "session_id" sid
                                                   "req_id" req-id
                                                   "op" "sci-eval"
                                                   "ok" (boolean (:ok? eval-res))
                                                   "now_ms" (.now js/Date)}
                                            (:ok? eval-res) (assoc "result" (:result eval-res))
                                            (not (:ok? eval-res)) (assoc "error" (when (:error eval-res) (name (:error eval-res))))
                                            (some? (:truncated? eval-res)) (assoc "truncated" (boolean (:truncated? eval-res)))
                                            (integer? (:duration-ms eval-res)) (assoc "duration_ms" (:duration-ms eval-res)))))))))))

(def api
  "Global BitechoBrowser API object with Closure :advanced-safe string property exports (Priority 4 & BIP-006 Part 2)."
  #js {"initNode" init-node
       "ctl" ctl
       "execCommand" exec-command
       "grantPeerRpc" grant-peer-rpc
       "revokePeerRpc" revoke-peer-rpc
       "listPeerRpcGrants" list-peer-rpc-grants
       "sendPeerRpc" send-peer-rpc
       "evalPeerRepl" eval-peer-repl
       "handlePeerRpcSciRequest" handle-peer-rpc-sci-request!
       "getSupportedVerbs" get-supported-verbs
       "getState" get-state
       "getStatus" get-status
       "stopNode" stop-node
       "connect" connect
       "connectMesh" connect-mesh
       "disconnectMesh" disconnect-mesh
       "openChannel" open-channel
       "acceptChannelOffer" accept-channel-offer
       "p2pOffer" p2p-offer
       "p2pAnswer" p2p-answer
       "setP2pChannelState" set-p2p-channel-state
       "broadcastMessage" broadcast-message
       "sendMessage" send-message
       "closeSession" close-session
       "getChatHistory" get-chat-history
       "getSessions" get-sessions
       "resolvePeer" resolve-peer
       "onStateChange" on-state-change
       "handleVisibilityChange" handle-visibility-change!
       "saveStateToIndexedDB" save-state-to-indexed-db
       "loadStateFromIndexedDB" load-state-from-indexed-db
       "loadStateFromIndexedDb" load-state-from-indexed-db
       "restoreFromIndexedDB" restore-from-indexed-db!
       "restoreFromIndexedDb" restore-from-indexed-db!
       "createOffer" create-offer
       "acceptOffer" accept-offer
       "sendSealedMessage" send-sealed-message
       "runSubnetDemo" run-subnet-demo
       "runZeroBurnSubnetDemo" run-zero-burn-subnet-demo
       "runFederationDemo" run-federation-demo
       "runThreeWayP2pBroadcastDemo" run-three-way-p2p-broadcast-demo
       "initAnchor" init-anchor
       "getAnchorDashboard" get-anchor-dashboard
       "registerYubiKey" register-yubikey
       "recoverFromYubiKey" recover-from-yubikey
       "recoverFromWebCrypto" recover-from-webcrypto
       "createDiscoverableCredential" create-discoverable-credential
       "getDiscoverableCredential" get-discoverable-credential
       "derivePrfMldsa65Seat" derive-prf-mldsa65-seat
       "signPrfMldsa65Proof" sign-prf-mldsa65-proof
       "rotatePrincipal" rotate-principal!
       "provisionKemKeys" provision-kem-keys!
       "rotateKemKeys" rotate-kem-keys!
       "queueOffer" queue-offer
       "generateNonExtractableKey" generate-non-extractable-key
       "approveOffer" approve-offer-cmd
       "denyOffer" deny-offer-cmd
       "superviseAgent" supervise-agent-cmd
       "revokeAgentDac" revoke-agent-dac-cmd
       "encodeBech32m" encode-bech32m-cmd
       "decodeBech32m" decode-bech32m-cmd
       "runAnchorEndToEndDemo" run-anchor-end-to-end-demo
       "submitBip" submit-bip-cmd
       "consentBip" consent-bip-cmd
       "objectBip" object-bip-cmd
       "getBipStatus" get-bip-status-cmd
       "claimHardwareKeyFaucet" claim-hardware-key-faucet!
       "submitRelayEnvelope" submit-relay-envelope!
       "pollRelayEnvelopes" poll-relay-envelopes!
       "ackRelayEnvelopes" ack-relay-envelopes!
       "fetchRelayChainState" fetch-relay-chain-state!
       "queryStatusz" query-statusz!
       "checkBundleFreshness" (fn [remote-ver]
                                (let [na @active-node-atom
                                      st (if na @na {:diagnostics {}})
                                      res (browser/check-browser-bundle-freshness st config/version remote-ver)]
                                  (when (and na (not (:fresh? res)))
                                    (swap! na update-in [:conn :diagnostics :stale-browser-bundle] inc0))
                                  (clj->js res)))
       "startAutoUpdater" start-browser-auto-updater!
       "getAutoUpdaterStatus" (fn [] (clj->js (or (:updater @browser-runtime-atom) {})))
       "version" config/version})

(defn- js-params->clj-map
  "Safely converts a JS object (including null-prototype or cross-realm objects) or CLJ map
   into a Clojure map for browser CLI verb dispatch."
  [params]
  (cond
    (nil? params) {}
    (map? params) params
    (string? params) {"topic" params "verb" params}
    (= "object" (js* "typeof ~{}" params))
    (let [ks (js/Object.keys params)]
      (reduce (fn [acc k]
                (let [v (gobj/get params k)]
                  (assoc acc k (if (and (some? v) (= "object" (js* "typeof ~{}" v)))
                                 (if (js/Array.isArray v)
                                   (vec (map #(if (and (some? %) (= "object" (js* "typeof ~{}" %)))
                                                (js-params->clj-map %)
                                                %)
                                             (array-seq v)))
                                   (js-params->clj-map v))
                                 v))))
              {}
              (array-seq ks)))
    :else {}))

(defn exec-light-node-verb
  "Executes a single CLI verb (kebab-case or camelCase) with optional JS/CLJ params object
   against the active browser light node. Always returns a JS Promise resolving to a clean
   plain JS object matching Node/JVM light-node JSON output semantics (Rules 2, 5, 6)."
  ([verb] (exec-light-node-verb verb nil nil))
  ([verb params] (exec-light-node-verb verb params nil))
  ([verb params opts]
   (js/Promise.
    (fn [resolve _reject]
      (let [norm-verb (browser-cli/js-method-name->verb (str (or verb "")))
            params-clj (js-params->clj-map params)
            opts-clj (cond
                       (nil? opts) {}
                       (map? opts) opts
                       :else (let [c (js->clj opts :keywordize-keys true)]
                               (if (map? c) c {})))
            node-atom (or (:node-atom opts-clj) @active-node-atom)]
        (cond
          (= norm-verb "help")
          (let [topic (or (when (string? params) params) (browser/kget params-clj "verb" :verb "topic" :topic))]
            (res-js resolve (browser-cli/build-browser-help topic)))

          (cli/help-requested? params-clj)
          (res-js resolve (browser-cli/build-browser-help norm-verb))

          (contains? browser-cli/browser-unsupported-verbs norm-verb)
          (let [norm (browser-cli/normalize-cli-invocation norm-verb params-clj)]
            (when (deref-safe node-atom)
              (dispatch-mesh-peer-event!
               node-atom
               "cli"
               {:type :unknown-event
                :error "unsupported-in-browser"
                :verb norm-verb
                :timestamp-ms (.now js/Date)}
               nil))
            (res-js resolve (:response norm)))

          (not (deref-safe node-atom))
          (resolve #js {:ok false :error "node-not-initialized" :verb norm-verb})

          (= norm-verb "status")
          (resolve (get-status node-atom))

          (= norm-verb "statusz")
          (execute-ctl-statusz! params-clj resolve)

          (= norm-verb "tracker-live-fold")
          (execute-tracker-live-fold! node-atom params-clj resolve)

          (= norm-verb "provision-kem-keys")
          (.then (provision-kem-keys! (assoc params-clj :node-atom node-atom)) resolve)

          (= norm-verb "rotate-kem-keys")
          (.then (rotate-kem-keys! (assoc params-clj :node-atom node-atom)) resolve)

          :else
          (let [run-verb!
                (fn []
                  (let [node-snap @node-atom
                        priv (or (get-in node-snap [:keypair :private-key])
                                 (:privkey-bytes @anchor-state-atom))
                        exec-res (browser-cli/dispatch-browser-cli node-snap norm-verb params-clj priv)
                        resp (browser/annotate-browser-keystore-error
                              (:response exec-res)
                              (detect-browser-keystore-tier node-snap))]
                    (commit-exec-cli-state! node-atom exec-res)
                    (dispatch-cli-http-effects!
                     node-atom exec-res resp params-clj norm-verb resolve
                     {:local-only? (browser/kget params-clj "local_only" "local-only" "localOnly")})))]
            (if (and (puzzle-ops/command-requires-sci? norm-verb params-clj)
                     (not (puzzle-ops/sci-loaded?)))
              (-> (ensure-sci-loaded!)
                  (.then (fn [lr]
                           (if (true? (gobj/get lr "ok"))
                             (run-verb!)
                             (resolve lr)))))
              (run-verb!)))))))))

(defn exec-light-node-cli
  "Executes a CLI string (e.g. \"p2p-channel-state --session-id s1 --connected true\")
   or argv array against the active browser light node, returning a JS Promise."
  ([argv-or-str] (exec-light-node-cli argv-or-str nil))
  ([argv-or-str opts]
   (let [input-clj (cond
                     (string? argv-or-str) argv-or-str
                     (vector? argv-or-str) argv-or-str
                     (sequential? argv-or-str) (vec argv-or-str)
                     (map? argv-or-str) argv-or-str
                     (nil? argv-or-str) "status"
                     :else (js->clj argv-or-str))
         parsed (cli/parse-cli-command input-clj)]
     (cond
       (and (:ok? parsed) (contains? browser-cli/browser-unsupported-verbs (:verb parsed)))
       (exec-light-node-verb (:verb parsed) (:opts parsed) opts)

       (and (:ok? parsed) (= "help" (:verb parsed)))
       (exec-light-node-verb "help" (first (:args parsed)) opts)

       (and (:ok? parsed)
            (or (cli/help-requested? (:opts parsed))
                (cli/help-requested? (:cmd-map parsed))))
       (exec-light-node-verb (:verb parsed) {"help" true} opts)

       :else
       (ctl input-clj opts)))))

(defn get-peers-status
  "Returns a JS Promise resolving to the full validator mesh + P2P peer diagnostics object."
  ([] (get-peers-status @active-node-atom))
  ([node-atom]
   (let [na (active-na node-atom)]
     (if-not (deref-safe na)
       (node-not-initialized-promise)
       (let [node @na
             summary (browser/summarize-mesh-diagnostics (:mesh-conns node))
             p2p-peers (into {}
                             (map (fn [[pk entry]]
                                    [pk {:peerId pk
                                         :sessionId (:session-id entry)
                                         :generation (long (or (:generation entry) 0))
                                         :readyState (when-let [dc (:channel entry)]
                                                       (.-readyState dc))}]))
                             (or (:p2p-channels node) {}))]
         (p-js {:ok true
                :totalPeers (:total-peers summary)
                :openPeers (:open-peers summary)
                :dialingPeers (:dialing-peers summary)
                :closedPeers (:closed-peers summary)
                :degraded (:degraded? summary)
                :lastError (:last-error summary)
                :iceDisconnects (:ice-disconnects summary)
                :iceReconnects (:ice-reconnects summary)
                :closeCount (:close-count summary)
                :dialFailures (:dial-failures summary)
                :peers (format-peer-diagnostics-js (:peers summary))
                :p2pPeers p2p-peers
                :recentEvents (format-recent-events-js (:recent-events summary))}))))))

(defn get-light-node-status
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok, apiVersion, phase, generation, pubkey,
   finalizedEpoch, balance, spendable, lastError, dropped, diagnostics, ... }`."
  ([] (get-light-node-status @active-node-atom))
  ([node-atom]
   (let [na (resolve-direct-node-atom node-atom)]
     (if-not (deref-safe na)
       (js/Promise.resolve #js {"ok" false
                                "apiVersion" browser-cli/api-version
                                "error" "node-not-initialized"})
       (let [st-js (get-status na)
             node @na
             light-st (:light-state node)
             diag-js (gobj/get st-js "diagnostics")
             fin-epoch (long (or (browser/kget light-st :finalized-epoch :epoch) 0))]
         (gobj/set st-js "ok" true)
         (gobj/set st-js "apiVersion" browser-cli/api-version)
         (gobj/set st-js "finalizedEpoch" fin-epoch)
         (gobj/set st-js "lastError" (when diag-js (gobj/get diag-js "lastError")))
         (gobj/set st-js "dropped" (if diag-js (gobj/get diag-js "dropped") 0))
         (gobj/set st-js "pendingOffers" (clj->js (redact-for-js (or (:pending-offers light-st) {}))))
         (js/Promise.resolve st-js))))))

(defn- with-opts-node
  "Resolves the active browser node atom from `opts`, returning `node-not-initialized-promise`
   when uninitialized or invoking `(f na opts-clj)`."
  ([opts f] (with-opts-node opts nil f))
  ([opts uninit-extra f]
   (let [opts-clj (js-params->clj-map opts)
         na (resolve-node-atom opts-clj)]
     (if-not (deref-safe na)
       (if uninit-extra (node-not-initialized-promise uninit-extra) (node-not-initialized-promise))
       (f na opts-clj)))))

(defn list-petnames-v1
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, petnames: [{ pubkey, petname, voiceId, color }] }`."
  ([] (list-petnames-v1 nil))
  ([opts]
   (with-opts-node opts {"petnames" #js []}
     (fn [na _]
       (js/Promise.resolve
        #js {"ok" true
             "petnames" (clj->js (mapv #(array-map "pubkey" (:pubkey %) "petname" (:petname %)
                                                   "voiceId" (:voice-id %) "color" (:color %))
                                       (browser-cli/list-petname-entries @na)))})))))

(defn set-petname-v1
  "D40.4 v1.0.0: Sets `{ petname, voiceId, color }` for `pubkey` in local Rolodex state,
   preserving 100% compatibility with existing `:petnames` and persisting to IndexedDB."
  ([pubkey meta-opts] (set-petname-v1 pubkey meta-opts nil))
  ([pubkey meta-opts opts]
   (with-opts-node opts
     (fn [na _]
       (let [meta-clj (if (string? meta-opts) {:petname meta-opts} (js-params->clj-map meta-opts))
             res (browser-cli/merge-petname-entry @na pubkey meta-clj)]
         (if-not (:ok? res)
           (do (when-let [diag (:diagnose res)] (emit-diagnose-event! na diag))
               (js/Promise.resolve #js {"ok" false "error" (name (:error res))}))
           (let [entry (:entry res)]
             (reset! na (:state res))
             (persist-na! na)
             (notify-ui-listeners!)
             (js/Promise.resolve #js {"ok" true "pubkey" (:pubkey entry) "petname" (:petname entry)
                                      "voiceId" (:voice-id entry) "color" (:color entry)}))))))))

(defn list-sessions-v1
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, sessions: [...] }`."
  ([] (list-sessions-v1 nil))
  ([opts]
   (with-opts-node opts {"sessions" #js []}
     (fn [na _]
       (let [node @na
             sessions (or (get-in node [:light-state :sessions]) (:sessions node) {})
             items (mapv (fn [[sid s]]
                           (browser-cli/session->list-item sid s (redact-for-js s)
                                                           (browser-cli/resolve-petname-entry node (:peer s))))
                         (sort-by first sessions))]
         (js/Promise.resolve #js {"ok" true "sessions" (clj->js items) "sessionsMap" (get-sessions na)}))))))

(defn list-subnets-v1
  "D40.4 v1.0.0: Returns a Promise resolving to `{ ok: true, subnets: [...] }`."
  ([] (list-subnets-v1 nil))
  ([opts]
   (with-opts-node opts {"subnets" #js []}
     (fn [na _]
       (let [node @na
             light-st (:light-state node)
             raw-subs (browser/kget light-st :subscribed-subnets :subnets)
             eff-subs (vec (distinct (concat (when-let [s (:subnet-id node)] [s])
                                             (when-let [s (:subnet-id light-st)] [s])
                                             (map str (or raw-subs [])))))]
         (js/Promise.resolve #js {"ok" true
                                  "subnetId" (or (:subnet-id node) (:subnet-id light-st) config/default-network-uri)
                                  "subnets" (clj->js eff-subs)}))))))

(defn subscribe-subnets-v1
  "BIP-027 S6.7: Subscribes the browser light-node to `subnets` (comma-separated string or array)
   and persists the updated `:subscribed-subnets` set. Returns a Promise resolving to `{ ok, subnets }`."
  ([subnets] (subscribe-subnets-v1 subnets nil))
  ([subnets opts]
   (with-opts-node opts
     (fn [na _]
       (let [node @na
             raw-subs (if (and (some? subnets) (not (string? subnets)) (not (coll? subnets)) (not (array? subnets)))
                        (let [m (js-params->clj-map subnets)]
                          (browser/kget m "subnets" :subnets "subnet_id" "subnet-id"))
                        subnets)
             sub-vec (cond
                       (string? raw-subs) (vec (remove str/blank? (map str/trim (str/split raw-subs #","))))
                       (coll? raw-subs) (vec (remove str/blank? (map (comp str/trim str) raw-subs)))
                       (array? raw-subs) (vec (remove str/blank? (map (comp str/trim str) (array-seq raw-subs))))
                       :else [])
             cmd-res (hub-dispatch/handle-command (:light-state node)
                                                  {"cmd" "subscribe-subnets" "subnets" sub-vec}
                                                  (node-privkey node))
             new-st (:state cmd-res)]
         (swap! na assoc :light-state new-st)
         (persist-na! na)
         (notify-ui-listeners!)
         (js/Promise.resolve #js {"ok" (boolean (get (:response cmd-res) "ok" true))
                                  "subnets" (clj->js (vec (sort (hub-dispatch/effective-subscribed-subnets new-st))))}))))))

(defn- route-and-commit-delivery!
  "Routes `out-envs`, commits delivery outcome via `hub-dispatch/commit-delivery-outcome`,
   updates `:light-state`/`:sessions`/`:chat-history`, emits diagnostics, persists, and notifies UI."
  [na prep-res intent out-envs make-history-entry]
  (let [route-outcomes (mapv #(route-browser-envelope! na %) out-envs)
        mesh-ok? (boolean (some :mesh-submitted? route-outcomes))
        p2p-ok? (boolean (some :p2p-direct? route-outcomes))
        mesh-peers (reduce + 0 (map #(long (or (:mesh-peers-targeted %) 0)) route-outcomes))
        p2p-peers (reduce + 0 (map #(long (or (:p2p-peers-targeted %) 0)) route-outcomes))
        first-err (some :error route-outcomes)
        committed (hub-dispatch/commit-delivery-outcome
                   (:state prep-res)
                   intent
                   {:mesh-submitted? mesh-ok?
                    :p2p-direct? p2p-ok?
                    :mesh-peers-targeted mesh-peers
                    :p2p-peers-targeted p2p-peers
                    :error first-err
                    :now-ms (.now js/Date)})
        new-st (:state committed)
        resp (:response committed)
        cmd-ok? (boolean (:ok? committed))]
    (swap! na (fn [curr]
                (-> curr
                    (assoc :light-state new-st)
                    (assoc :sessions (:sessions new-st))
                    (update :chat-history
                            (fn [h] (conj (vec (or h [])) (make-history-entry curr cmd-ok? resp)))))))
    (doseq [diag-ev (:stdout-events committed)]
      (emit-diagnose-event! na diag-ev))
    (persist-na! na)
    (notify-ui-listeners!)
    {:ok? cmd-ok?
     :resp resp
     :mesh-ok? mesh-ok?
     :p2p-ok? p2p-ok?
     :peers-targeted (+ mesh-peers p2p-peers)}))

(defn- normalize-js-arg1
  [arg1]
  (if (and (some? arg1) (= "object" (js* "typeof ~{}" arg1)) (not (map? arg1))) (js-params->clj-map arg1) arg1))

(defn send-message-v1
  "D40.4 v1.0.0: Multi-line UTF-8 safe sealed message sender accepting either
   `(sessionId, text)` positional or `({sessionId, text})` object.
   Returns a Promise resolving to `{ ok, sessionId, seq, burn, error }`."
  ([arg1] (send-message-v1 arg1 nil nil))
  ([arg1 arg2] (send-message-v1 arg1 arg2 nil))
  ([arg1 arg2 opts]
   (let [opts-clj (js-params->clj-map opts)
         na (resolve-node-atom opts-clj)
         parsed (browser-cli/normalize-send-message-args (normalize-js-arg1 arg1) arg2)]
     (cond
       (not (:ok? parsed))
       (send-error-promise "sessionId" nil (name (:error parsed)))

       (not (deref-safe na))
       (send-error-promise "sessionId" (:session-id parsed) "node-not-initialized")

       :else
       (let [node @na
             privkey (active-privkey node)
             sid (:session-id parsed)
             text (:text parsed)]
         (if-not privkey
           (send-error-promise "sessionId" sid "hardware-unlock-required")
           (let [sessions (or (get-in node [:light-state :sessions]) {})
                 direct-sess (get sessions sid)
                 target-pub (if direct-sess
                              (:peer direct-sess)
                              (resolve-peer-target node sid))
                 resolved-sid (resolve-best-open-session-id sessions target-pub (when direct-sess sid))
                 resolved-sess (when resolved-sid (get sessions resolved-sid))
                 actual-peer-pub (or (:peer resolved-sess) target-pub)
                 now-ms (.now js/Date)
                 cmd-map (cond-> {"cmd" "send"
                                  "peer" actual-peer-pub
                                  "text" text
                                  "message" text
                                  "now_ms" now-ms}
                           resolved-sid (assoc "session_id" resolved-sid))
                 prep-res (hub-session/prepare-send (:light-state node) cmd-map privkey)
                 out-envs (:net-envelopes prep-res)
                 intent (:fanout-intent prep-res)]
             (if-not (and (:ok? prep-res) (seq out-envs))
               (do
                 (swap! na assoc :light-state (:state prep-res))
                 (notify-ui-listeners!)
                 (send-error-promise "sessionId" (or resolved-sid sid) (or (get-in prep-res [:response "error"]) "no-open-session-for-peer") true))
               (let [{:keys [ok? resp mesh-ok? p2p-ok? peers-targeted]}
                     (route-and-commit-delivery!
                      na prep-res intent out-envs
                      (fn [curr cmd-ok? r]
                        {:timestamp (.toISOString (js/Date.))
                         :direction :outgoing
                         :peer (or (:petname (browser-cli/resolve-petname-entry curr actual-peer-pub))
                                   actual-peer-pub)
                         :sessionId (or (get r "session_id") resolved-sid sid)
                         :seq (get r "seq")
                         :text text
                         :status (if cmd-ok? :sent :failed)
                         :error (when-not cmd-ok? (get r "error"))}))]
                 (js/Promise.resolve #js {"ok" ok?
                                          "sessionId" (or (get resp "session_id") resolved-sid sid)
                                          "seq" (get resp "seq")
                                          "burn" (long (or (get resp "burn") 0))
                                          "meshSubmitted" mesh-ok?
                                          "p2pDirect" p2p-ok?
                                          "peersTargeted" peers-targeted
                                          "error" (when-not ok?
                                                    (or (get resp "error") "mesh-submit-failed"))}))))))))))

(defn- ensure-browser-mldsa65-pk-sig!
  "Bug B4: Signs & caches `:mldsa65-pk-sig` on `[:live-mldsa65]` (sync or async WebCrypto)."
  [na]
  (let [node (deref-safe na)
        provider (when node (active-browser-key-provider node))
        req (when provider (browser/browser-live-mldsa65-binding-request node (try (kp/public-key provider) (catch :default _ nil))))]
    (if-not req
      (js/Promise.resolve nil)
      (let [{:keys [dsa-pk-hex binding-bytes]} req
            commit! #(when % (swap! na browser/attach-browser-live-mldsa65-pk-sig dsa-pk-hex %))
            s (try (kp/sign provider binding-bytes) (catch :default _ nil))]
        (if (and (fressian/bytes? s) (= 64 (fressian/count-bytes s)))
          (js/Promise.resolve (commit! s))
          (try (-> (js/Promise.resolve (kp/sign-async provider binding-bytes)) (.then commit!) (.catch (constantly nil)))
               (catch :default _ (js/Promise.resolve nil))))))))

(defn hydrate-browser-live-mldsa65!
  "Returns unlocked in-memory `:live-mldsa65` signing credentials for `na`, lazily deriving
   a deterministic ML-DSA-65 keypair from `(kp/derive-domain-key provider \"bitecho-bip047-mldsa65-seed-v2\")`
   when absent so Browser outbound `:p2p-encrypted-broadcast` messages sign with Hybrid
   Ed25519+ML-DSA-65. Validates both cached and derived `:live-mldsa65` keys against rotated
   on-chain `[:light-state :principal-id]`, failing closed (`nil` + counted `:diagnose`) on
   divergence instead of silently swapping a mismatched key. Also caches `:mldsa65-pk-sig`
   (Bug B4 inline Ed25519->ML-DSA-65 key-binding) in memory. Never persists `:live-mldsa65`
   to IndexedDB/localStorage."
  [na]
  (when (deref-safe na)
    (let [node @na
          guard-and-commit!
          (fn [candidate fallback-to-existing?]
            (let [win (volatile! nil)]
              (swap! na (fn [curr]
                          (let [chk (browser/guard-browser-live-mldsa65-node
                                     curr (if fallback-to-existing? (or (:live-mldsa65 curr) candidate) candidate))]
                            (vreset! win chk)
                            (:node chk))))
              (let [chk @win]
                (when-let [d (and (not (:ok? chk)) (:diagnose chk))]
                  (try (emit-browser-event! na (assoc d :type "diagnose" :timestamp-ms (.now js/Date))) (catch :default _ nil)))
                (:live chk))))
          live (if-let [existing (:live-mldsa65 node)]
                 (guard-and-commit! existing true)
                 (when-let [provider (active-browser-key-provider node)]
                   (when-let [candidate
                              (try
                                (when-let [dsa-seed (kp/derive-domain-key provider "bitecho-bip047-mldsa65-seed-v2")]
                                  (let [dsa-kp (pqc/mldsa65-keygen-deterministic dsa-seed)]
                                    (when (:ok? dsa-kp)
                                      {:mldsa65-pk-hex (str/lower-case (basalt/bytes->hex (:public-key dsa-kp)))
                                       :mldsa65-privkey-bytes (:private-key dsa-kp)})))
                                (catch :default _ nil))]
                     (guard-and-commit! candidate false))))]
      (when live
        (ensure-browser-mldsa65-pk-sig! na)
        (:live-mldsa65 @na)))))

(defn send-broadcast-v1
  "D40.4 v1.0.0: Multi-line UTF-8 safe subnet broadcast sender accepting either
   `(subnetId, text)` positional or `({subnetId, text})` object.
   Returns a Promise resolving to `{ ok, subnetId, seq, burn, error }`."
  ([arg1] (send-broadcast-v1 arg1 nil nil))
  ([arg1 arg2] (send-broadcast-v1 arg1 arg2 nil))
  ([arg1 arg2 opts]
   (let [opts-clj (js-params->clj-map opts)
         na (resolve-node-atom opts-clj)
         parsed (browser-cli/normalize-send-broadcast-args (normalize-js-arg1 arg1) arg2)]
     (cond
       (not (:ok? parsed))
       (send-error-promise "subnetId" nil (name (:error parsed)))

       (not (deref-safe na))
       (send-error-promise "subnetId" (:subnet-id parsed) "node-not-initialized")

       :else
       (let [node @na
             privkey (active-privkey node)
             sub-id (:subnet-id parsed)
             text (:text parsed)
             {:keys [pqc-opts pqc-fail]} (pqc-broadcast-ctx na privkey)]
         (cond
           (not privkey)
           (send-error-promise "subnetId" sub-id "hardware-unlock-required")

           pqc-fail
           (send-error-promise "subnetId" sub-id (:error pqc-fail) true)

           :else
           (let [now-ms (.now js/Date)
                 prep-res (hub-msg/prepare-broadcast (ls-of na)
                                                     {"subnet_id" sub-id
                                                      "text" text
                                                      "message" text
                                                      "now_ms" now-ms}
                                                     privkey
                                                     pqc-opts)
                 out-envs (:net-envelopes prep-res)
                 intent (:fanout-intent prep-res)]
             (if-not (and (:ok? prep-res) (seq out-envs))
               (do
                 (swap! na assoc :light-state (:state prep-res)) (persist-na! na) (notify-ui-listeners!)
                 (send-error-promise "subnetId" sub-id (or (get-in prep-res [:response "error"]) "broadcast-prepare-failed") true))
               (let [{:keys [ok? resp mesh-ok? p2p-ok? peers-targeted]}
                     (route-and-commit-delivery!
                      na prep-res intent out-envs
                      (fn [_ cmd-ok? r]
                        (let [out-sub (or (get r "subnet_id") sub-id)
                              out-msg-id (get r "msg_id")
                              out-encrypted? (true? (get r "encrypted"))
                              out-key-epoch (get r "key_epoch")
                              out-suite-id (get r "suite_id")]
                          (cond-> {:timestamp (.toISOString (js/Date.))
                                   :direction :outgoing
                                   :peer out-sub
                                   :sessionId out-sub
                                   :seq (get r "seq")
                                   :text text
                                   :status (if cmd-ok? :sent :failed)
                                   :error (when-not cmd-ok? (get r "error"))}
                            out-msg-id (assoc :msgId out-msg-id)
                            out-encrypted? (assoc :encrypted true)
                            (some? out-key-epoch) (assoc :keyEpoch out-key-epoch)
                            out-suite-id (assoc :suiteId out-suite-id)))))]
                 (js/Promise.resolve #js {"ok" ok?
                                          "subnetId" (or (get resp "subnet_id") sub-id)
                                          "seq" (get resp "seq")
                                          "msgId" (get resp "msg_id")
                                          "burn" (long (or (get resp "burn") 0))
                                          "encrypted" (true? (get resp "encrypted"))
                                          "keyEpoch" (get resp "key_epoch")
                                          "suiteId" (get resp "suite_id")
                                          "meshSubmitted" mesh-ok?
                                          "p2pDirect" p2p-ok?
                                          "peersTargeted" peers-targeted
                                          "error" (when-not ok? (get resp "error"))}))))))))))

(defn browser-http-rpc-sender!
  "BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b: Browser `js/fetch` sender for signed binary
   Fressian storage RPC envelopes to `POST /relay/v1/send`, decoding via shared
   `ln-shared/decode-http-rpc-response`."
  [relay-endpoint wire-bytes _rpc-req on-done]
  (if-not (exists? js/fetch)
    (on-done (ln-shared/decode-http-rpc-response {:error "global-fetch-unavailable"}))
    (-> (js/fetch relay-endpoint
                  #js {"method" "POST"
                       "headers" #js {"Content-Type" "application/octet-stream"}
                       "body" wire-bytes})
        (.then (fn [resp]
                 (let [st (when resp (.-status resp))]
                   (-> (.text resp)
                       (.then (fn [txt]
                                (let [body-map (when (ln-shared/non-blank-str? txt)
                                                 (try (js->clj (js/JSON.parse txt)) (catch :default _ nil)))]
                                  (on-done (ln-shared/decode-http-rpc-response {:status st :body-map body-map})))))
                       (.catch (fn [err]
                                 (on-done (ln-shared/decode-http-rpc-response {:status st :error (str err)}))))))))
        (.catch (fn [err]
                  (on-done (ln-shared/decode-http-rpc-response {:error (str err)})))))))

(defn- resolve-browser-read-auth-context
  [na provider-override]
  (let [snap (when (deref-safe na) @na)
        id (:identity snap)
        kp-map (:keypair snap)
        provider (or provider-override
                     (when (map? snap)
                       (or (:key-provider id)
                           (:key-provider snap)
                           (try (active-browser-key-provider snap) (catch :default _ nil)))))
        locked? (boolean (and provider (= :webauthn-locked (try (kp/security-tier provider) (catch :default _ nil)))))
        pk (or (browser/kget id :pubkey-hex :pubkey) (get-in snap [:light-state :pubkey]) (browser/kget kp-map :pubkey-hex :pubkey) (when-let [pub-bytes (:public-key kp-map)]
                                                                                                                                      (try (fressian/bytes->hex pub-bytes) (catch :default _ nil))) (when provider (try (kp/public-key provider) (catch :default _ nil))))
        sk (or (:privkey-bytes id) (browser/kget kp-map :privkey-bytes :private-key))]
    {:pk pk :sk sk :provider provider :locked? locked?}))

(defn- browser-synced-epoch
  "Returns positive synced consensus epoch from browser node atom `na` if available, else nil."
  [na]
  (when na
    (let [cur (if (satisfies? IDeref na) @na na)
          ls (:light-state cur)
          ep (or (get-in ls [:account :finalized-epoch]) (browser/kget ls :finalized-epoch :epoch) (browser/kget cur :finalized-epoch :epoch) 0)]
      (when (and (integer? ep) (pos? ep))
        (long ep)))))

(defn browser-read-auth-fetch-opts
  "Builds `fetch` init options with signed BIP A Wave 2 (U5) / Wave 10B `X-Bitecho-Read-Sig`
   headers (v2 `X-Bitecho-Read-Epoch` when synced, else legacy v1 `X-Bitecho-Read-Ts`)
   when `na` has an unlocked synchronous browser identity/keypair (supporting live `create-browser-node`
   shape `:light-state` + `:keypair {:public-key :private-key}` and sync `IKeyProvider`);
   falls back to unsigned `{\"method\" method}` when locked, uninitialized, or async-only."
  [na method path subnet]
  (let [m-str (str (or method "GET"))
        base #js {"method" m-str}
        {:keys [pk sk provider locked?]} (resolve-browser-read-auth-context na nil)
        ep (browser-synced-epoch na)]
    (if (and (string? pk) (not (str/blank? pk)) (or sk (and provider (not locked?))))
      (try
        (let [signer (if sk
                       sk
                       (fn [payload-bytes]
                         (let [sig (kp/sign provider payload-bytes)]
                           (if (and (map? sig) (false? (:ok? sig)))
                             (throw (ex-info "async-sign-required" sig))
                             sig))))
              ts (.now js/Date)
              nonce (str ts "-" (js/Math.random))]
          (attach-read-auth-headers! base signer pk m-str path subnet ts ep nonce false))
        (catch :default _ base))
      base)))

(defn browser-read-auth-fetch-opts-async
  "Async Promise variant of `browser-read-auth-fetch-opts` supporting non-extractable WebCrypto /
   WebAuthn PRF `IAsyncKeyProvider` via `kp/sign-async` as well as synchronous memory keys.
   Resolves to `fetch` init object with `X-Bitecho-Read-Sig` headers (v2 `X-Bitecho-Read-Epoch`
   when synced unless `force-v1?`, else legacy v1 `X-Bitecho-Read-Ts`; unsigned when locked)."
  ([na method path subnet]
   (browser-read-auth-fetch-opts-async na method path subnet nil false))
  ([na method path subnet provider-override]
   (browser-read-auth-fetch-opts-async na method path subnet provider-override false))
  ([na method path subnet provider-override force-v1?]
   (let [m-str (str (or method "GET"))
         base #js {"method" m-str}
         {:keys [pk sk provider locked?]} (resolve-browser-read-auth-context na provider-override)
         ep (when-not (true? force-v1?) (browser-synced-epoch na))]
     (if-not (and (string? pk) (not (str/blank? pk)) (or sk (and provider (not locked?))))
       (js/Promise.resolve base)
       (let [ts (.now js/Date)
             nonce (str ts "-" (js/Math.random))]
         (if sk
           (try
             (js/Promise.resolve (attach-read-auth-headers! base sk pk m-str path subnet ts ep nonce force-v1?))
             (catch :default _ (js/Promise.resolve base)))
           (let [msg-bytes (if ep
                             (core-infra/http-read-auth-v2-signing-bytes
                              m-str (str (or path "")) (str (or subnet "")) ep nonce)
                             (core-infra/http-read-auth-signing-bytes
                              m-str (str (or path "")) (str (or subnet "")) ts nonce))]
             (-> (js/Promise.resolve (kp/sign-async provider msg-bytes))
                 (.then (fn [sig-bytes]
                          (if (or (nil? sig-bytes)
                                  (and (map? sig-bytes) (false? (:ok? sig-bytes)))
                                  (not (fressian/bytes? sig-bytes)))
                            base
                            (let [hdrs (if ep
                                         (core-infra/format-http-read-auth-v2-headers pk ep nonce sig-bytes)
                                         (core-infra/format-http-read-auth-headers pk ts nonce sig-bytes))]
                              (gobj/set base "headers" (clj->js hdrs))
                              base))))
                 (.catch (fn [_] base))))))))))

(defn browser-read-auth-fetch-async!
  "Wave 10B-r2: Executes a signed browser `fetch` using v2 `X-Bitecho-Read-Epoch` when synced;
   if an N-1 Wave 9 relay returns an exact legacy 403 rejection (`should-fallback-http-auth-v1?`),
   emits counted Rule 5 `:http-auth-v1-n1-fallback` and retries ONCE with legacy v1."
  ([na url method path subnet]
   (browser-read-auth-fetch-async! na url method path subnet nil nil))
  ([na url method path subnet provider-override]
   (browser-read-auth-fetch-async! na url method path subnet provider-override nil))
  ([na url method path subnet provider-override fetch-fn]
   (let [do-fetch! (or fetch-fn js/fetch)
         ep (browser-synced-epoch na)]
     (-> (browser-read-auth-fetch-opts-async na method path subnet provider-override false)
         (.then (fn [opts] (do-fetch! url opts)))
         (.then (fn [resp]
                  (if (and ep resp (= 403 (gobj/get resp "status")))
                    (let [clone-fn (gobj/get resp "clone")
                          probe-resp (if (fn? clone-fn) (.call clone-fn resp) resp)
                          text-fn (when probe-resp (gobj/get probe-resp "text"))]
                      (if-not (fn? text-fn)
                        resp
                        (-> (.call text-fn probe-resp)
                            (.then (fn [body-str]
                                     (if (core-infra/should-fallback-http-auth-v1?
                                          {:kind :read :status 403 :body-str body-str})
                                       (do
                                         (when (deref-safe na)
                                           (swap! na update :light-state core-infra/bump-diagnostic-counter :http-auth-v1-n1-fallback))
                                         (emit-diagnose-event! na {:reason "http-auth-v1-n1-fallback"
                                                                   :kind "read"
                                                                   :path (str (or path ""))})
                                         (-> (browser-read-auth-fetch-opts-async na method path subnet provider-override true)
                                             (.then (fn [v1-opts] (do-fetch! url v1-opts)))))
                                       resp)))
                            (.catch (fn [_] resp)))))
                    resp)))))))

(defn- fetch-cold-browser-epoch-async!
  [na relay-base]
  (let [base (relay/normalize-relay-base-url (or (not-empty relay-base) (when (deref-safe na) (:relay-url @na)) (default-relay-origin)))]
    (if-not (and base (exists? js/fetch))
      (js/Promise.resolve 0)
      (-> (js/fetch (str base "/statusz?format=json") #js {:method "GET" :cache "no-store" :headers #js {"Accept" "application/json"}})
          (.then #(when (and % (.-ok %)) (.json %)))
          (.then (fn [d]
                   (let [m (when d (js->clj d :keywordize-keys true))
                         ep (long (max (or (browser/kget m :finalized_epoch :finalized-epoch) 0) (or (:epoch m) 0)))]
                     (when (and (pos? ep) (deref-safe na)) (swap! na update-in [:light-state :epoch] #(max ep (or % 0))))
                     ep)))
          (.catch (constantly 0))))))

(defn- commit-browser-storage-voucher!
  [na ls eff-ep prov-res eff-holder]
  (let [did (:dac-id prov-res)
        dac (get-in prov-res [:state :spend-dacs did])
        updated (when (and (:provisioned? prov-res) na @na)
                  (let [entry (if (and (some? did) (map? dac)) {did dac} (or (get-in prov-res [:state :spend-dacs]) {}))
                        nn (swap! na update-in [:light-state :spend-dacs] #(browser/merge-browser-storage-voucher-dacs % entry eff-holder))]
                    (persist-node-state! nn)
                    nn))
        eff-ls (or (:light-state updated) (when (:provisioned? prov-res) (:state prov-res)) ls)]
    (when-let [diag (:diagnose prov-res)]
      (emit-diagnose-event! na diag))
    {:state-snap (when (map? eff-ls)
                   (-> (select-keys eff-ls (into [:epoch :finalized-epoch :spend-dacs :faucet-spend-dacs]
                                                 ln-shared/env2-snapshot-keys))
                       (assoc :epoch eff-ep)))
     :eff-ep eff-ep}))

(defn- ensure-browser-storage-voucher-snapshot!
  "BIP-059 Phase A Hygiene (T0-1) + Bug B1: Ensures an unlocked browser node has an eligible
   self-signed `:spend-dac` voucher bound to its effective `:holder-id` (`echp1...` when
   ML-DSA-65 is hydrated, else `rpc-pk`) for storage RPC `op`."
  [na op rpc-pk rpc-sk explicit-v explicit-did ep-override]
  (let [node-snap (when na @na)
        ls (let [x (or (:light-state node-snap) node-snap)] (when (map? x) x))
        eff-ep (long (max (long (or ep-override 0)) (browser/best-known-browser-epoch node-snap)))
        eff-holder (or (:principal-id (browser/resolve-browser-principal-summary node-snap rpc-pk)) rpc-pk)
        prov-res (when (and (nil? explicit-v) (nil? explicit-did) (not-empty rpc-pk) (some? rpc-sk))
                   (transport-rpc/ensure-self-signed-storage-voucher
                    (or ls {})
                    {:op op :pubkey-hex rpc-pk :holder-id eff-holder :privkey-bytes rpc-sk
                     :current-epoch eff-ep :dac-id-prefix "vdac-browser-storage"}))]
    (commit-browser-storage-voucher! na ls eff-ep prov-res eff-holder)))

(defn- fetch-artifact-raw-blob!
  "Fetches a single raw artifact blob (without BIP-017a chunk-manifest reassembly)
   preferring signed `:blob-get-chunk` Storage RPC when unlocked credentials are present,
   falling back to HTTP `GET` across `(:urls plan)` with fail-closed SHA-256 verification.
   Invokes `(on-done {:ok? true :cid ... :bytes Uint8Array :content-type ... :base-url ... :transport ...})`
   or `(on-done {:ok? false :cid ... :expected-cid ... :error ... :reason ...})`."
  [na opts-clj plan on-done]
  (let [urls (:urls plan)
        expected-cid (:cid plan)
        {:keys [rpc-pk rpc-sk rpc-base prefer-rpc?]}
        (browser/resolve-artifact-rpc-context (deref-safe na) opts-clj plan)
        try-url!
        (fn try-url! [idx last-err]
          (if (>= idx (count urls))
            (do
              (emit-browser-event! na {:type "diagnose"
                                       :kind :artifact-fetch-failed
                                       :reason (or last-err "artifact-fetch-failed")
                                       :timestamp-ms (.now js/Date)})
              (on-done {:ok? false
                        :cid expected-cid
                        :bytes nil
                        :content-type nil
                        :error "artifact-fetch-failed"
                        :reason (or last-err "artifact-fetch-failed")}))
            (let [u (nth urls idx)
                  u-path (or (try (.-pathname (js/URL. u)) (catch :default _ nil))
                             (str "/artifact/v1/blob/" expected-cid))
                  u-sub (or (try (.get (.-searchParams (js/URL. u)) "subnet") (catch :default _ nil))
                            "")
                  u-base (second (re-matches #"^(https?://[^/]+).*$" (str u)))]
              (-> (browser-read-auth-fetch-async! na u "GET" u-path u-sub)
                  (.then (fn [resp]
                           (if-not (and resp (.-ok resp))
                             (let [st-code (when resp (.-status resp))]
                               (if (and resp (fn? (.-text resp)))
                                 (-> (.text resp)
                                     (.then (fn [txt]
                                              (try-url! (inc idx) (browser/format-http-fallback-error st-code txt))))
                                     (.catch (fn [_]
                                               (try-url! (inc idx) (browser/format-http-fallback-error st-code nil)))))
                                 (try-url! (inc idx) (browser/format-http-fallback-error st-code nil))))
                             (let [ct (or (when-let [hdrs (.-headers resp)]
                                            (.get hdrs "content-type"))
                                          "application/octet-stream")]
                               (-> (.arrayBuffer resp)
                                   (.then (fn [ab]
                                            (let [u8 (js/Uint8Array. ab)
                                                  vres (browser-cli/verify-artifact-bytes expected-cid u8)]
                                              (if (:ok? vres)
                                                (on-done {:ok? true
                                                          :cid (:cid vres)
                                                          :bytes u8
                                                          :content-type ct
                                                          :base-url u-base
                                                          :error nil})
                                                (do
                                                  (when (deref-safe na)
                                                    (swap! na
                                                           (fn [curr]
                                                             (-> curr
                                                                 (update-in [:conn :diagnostics :cid-mismatch] inc0)
                                                                 (assoc-in [:conn :diagnostics :last-error] (get-in vres [:diagnose :reason]))))))
                                                  (when-let [diag (:diagnose vres)]
                                                    (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))
                                                  (on-done {:ok? false
                                                            :cid (:actual-cid vres)
                                                            :expected-cid (:expected-cid vres)
                                                            :bytes nil
                                                            :content-type ct
                                                            :error (:error vres)
                                                            :reason (get-in vres [:diagnose :reason])})))))))))))
                  (.catch (fn [err]
                            (try-url! (inc idx) (str (or (when err (.-message err)) err "fetch-error")))))))))]
    (if prefer-rpc?
      (let [explicit-v (browser/kget opts-clj :voucher "voucher")
            explicit-did (browser/kget opts-clj :spend-dac-id "spendDacId" "spend_dac_id")
            _ (hydrate-browser-live-mldsa65! na)
            run-rpc!
            (fn [ep-override]
              (let [{:keys [state-snap eff-ep]} (ensure-browser-storage-voucher-snapshot!
                                                 na :blob-get-chunk rpc-pk rpc-sk explicit-v explicit-did ep-override)
                    rpc-opts (browser/build-browser-storage-rpc-opts
                              (when (deref-safe na) @na)
                              {:pubkey-hex rpc-pk
                               :privkey-bytes rpc-sk
                               :relay-url rpc-base
                               :relay-only? true
                               :wire-available? false
                               :current-epoch eff-ep
                               :state-snapshot state-snap})]
                (ln-shared/storage-rpc-get-blob!
                 nil
                 {:cid expected-cid
                  :subnet (browser/kget opts-clj :subnet "subnet")
                  :voucher explicit-v
                  :spend-dac-id explicit-did}
                 rpc-opts
                 {:send-http-rpc! browser-http-rpc-sender!
                  :emit-diagnose! (fn [diag]
                                    (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))}
                 (fn [rpc-res]
                   (if (:ok? rpc-res)
                     (on-done {:ok? true
                               :cid (:cid rpc-res)
                               :bytes (:bytes rpc-res)
                               :content-type (or (:media-type rpc-res) "application/octet-stream")
                               :base-url rpc-base
                               :transport (name (or (:transport rpc-res) :http))
                               :error nil})
                     (try-url! 0 (name (or (:error rpc-res) :storage-rpc-failed))))))))]
        (if (or explicit-v explicit-did (pos? (browser/best-known-browser-epoch (when (deref-safe na) @na))))
          (run-rpc! nil)
          (-> (fetch-cold-browser-epoch-async! na rpc-base) (.then run-rpc!))))
      (try-url! 0 nil))))

(defn get-artifact-v1
  "D40.4 v1.0.0 + BIP-UNIFIED-STORAGE-RPC-PHASE2 PR 3b + FIX-BROWSER-MULTICHUNK-REASSEMBLY:
   Fetches an artifact by `{ cid }` or `{ subnet, path }` (plus optional `{ baseUrl }`),
   preferring signed `:blob-get-chunk` storage RPC when an unlocked browser identity is
   available (falling back transparently to public-web `GET /artifact/v1/blob/<cid>`),
   verifies SHA-256 == `cid` fail-closed with counted `:diagnose` on mismatch, and when
   the fetched blob is a canonical BIP-017a v1 chunk manifest transparently reassembles
   all chunks fail-closed via `ln-shared/storage-rpc-reassemble-chunk-manifest!`.
   Returns `Promise<{ ok, cid, bytes: Uint8Array, contentType, error, ... }>`."
  [opts]
  (let [opts-clj (js-params->clj-map opts)
        na (resolve-node-atom opts-clj)
        plan (browser-cli/build-artifact-fetch-plan opts-clj)]
    (cond
      (not (:ok? plan))
      (do
        (when-let [diag (:diagnose plan)]
          (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date))))
        (js/Promise.resolve #js {"ok" false
                                 "cid" nil
                                 "bytes" nil
                                 "contentType" nil
                                 "error" (name (:error plan))
                                 "reason" (:reason plan)}))

      (not (exists? js/fetch))
      (do
        (emit-browser-event! na {:type "diagnose"
                                 :kind :fetch-unavailable
                                 :reason "global-fetch-unavailable"
                                 :timestamp-ms (.now js/Date)})
        (js/Promise.resolve #js {"ok" false
                                 "cid" (:cid plan)
                                 "bytes" nil
                                 "contentType" nil
                                 "error" "fetch-unavailable"}))

      :else
      (js/Promise.
       (fn [resolve _reject]
         (fetch-artifact-raw-blob!
          na opts-clj plan
          (fn [raw-res]
            (if-not (:ok? raw-res)
              (let [out #js {"ok" false
                             "cid" (:cid raw-res)
                             "bytes" nil
                             "contentType" (:content-type raw-res)
                             "error" (:error raw-res)}]
                (when-let [ecid (:expected-cid raw-res)]
                  (gobj/set out "expectedCid" ecid))
                (when-let [rsn (:reason raw-res)]
                  (gobj/set out "reason" rsn))
                (resolve out))
              (let [raw-bytes (:bytes raw-res)
                    u8 (when raw-bytes
                         (try (crypto/compact-u8 raw-bytes) (catch :default _ raw-bytes)))
                    mval (when u8 (chunk-const/try-parse-chunk-manifest-bytes u8))]
                (if-not mval
                  (let [out #js {"ok" true
                                 "cid" (:cid raw-res)
                                 "bytes" u8
                                 "contentType" (:content-type raw-res)
                                 "error" nil}]
                    (when-let [tr (:transport raw-res)]
                      (gobj/set out "transport" tr))
                    (resolve out))
                  (let [chunk-base (or (:base-url raw-res) (browser/kget opts-clj :base-url "baseUrl" :relay-url "relayUrl"))
                        fetch-chunk!
                        (fn [ch-cid cb]
                          (let [ch-opts (cond-> (-> opts-clj
                                                    (dissoc "cid" "path" :path "baseUrl" "base_url")
                                                    (assoc :cid ch-cid))
                                          chunk-base (assoc :base-url chunk-base))
                                ch-plan (browser-cli/build-artifact-fetch-plan ch-opts)]
                            (if-not (:ok? ch-plan)
                              (cb {:ok? false :error (or (:error ch-plan) :invalid-cid)})
                              (fetch-artifact-raw-blob!
                               na ch-opts ch-plan
                               (fn [ch-res]
                                 (if (:ok? ch-res)
                                   (cb {:ok? true
                                        :cid (:cid ch-res)
                                        :bytes (:bytes ch-res)
                                        :transport (:transport ch-res)})
                                   (cb {:ok? false
                                        :error (keyword (or (:error ch-res) "chunk-fetch-failed"))
                                        :reason (:reason ch-res)})))))))
                        emit-reassembly-diag!
                        (fn [diag]
                          (let [reason-kw (or (:reason diag) :chunk-reassembly-failed)]
                            (when (deref-safe na)
                              (swap! na
                                     (fn [curr]
                                       (-> curr
                                           (update-in [:conn :diagnostics reason-kw] inc0)
                                           (assoc-in [:conn :diagnostics :last-error]
                                                     (if (keyword? reason-kw) (name reason-kw) (str reason-kw)))))))
                            (emit-browser-event! na (assoc diag :type "diagnose" :timestamp-ms (.now js/Date)))))]
                    (hydrate-browser-live-mldsa65! na)
                    (ln-shared/storage-rpc-reassemble-chunk-manifest!
                     nil
                     mval
                     {:subnet (browser/kget opts-clj :subnet "subnet")
                      :voucher (browser/kget opts-clj :voucher "voucher")
                      :spend-dac-id (browser/kget opts-clj :spend-dac-id "spendDacId" "spend_dac_id")}
                     (browser/build-browser-storage-rpc-opts
                      (when (deref-safe na) @na)
                      {:relay-url chunk-base})
                     {:fetch-chunk! fetch-chunk!
                      :emit-diagnose! emit-reassembly-diag!}
                     (fn [rres]
                       (let [fmt (browser-cli/format-reassembled-artifact-result mval rres (:content-type raw-res))]
                         (if (:ok? fmt)
                           (let [out #js {"ok" true
                                          "cid" (:cid fmt)
                                          "totalSha256" (:total-sha256 fmt)
                                          "bytes" (:bytes fmt)
                                          "sizeBytes" (:size-bytes fmt)
                                          "contentType" (:content-type fmt)
                                          "mediaType" (:media-type fmt)
                                          "chunked" true
                                          "manifestCid" (:manifest-cid fmt)
                                          "error" nil}]
                             (when-let [tr (or (:transport fmt) (:transport raw-res))]
                               (gobj/set out "transport" tr))
                             (resolve out))
                           (let [out #js {"ok" false
                                          "cid" nil
                                          "expectedCid" (:expected-cid fmt)
                                          "bytes" nil
                                          "sizeBytes" 0
                                          "contentType" nil
                                          "mediaType" nil
                                          "chunked" true
                                          "manifestCid" (:manifest-cid fmt)
                                          "error" (:error fmt)
                                          "reason" (:reason fmt)}]
                             (resolve out)))))))))))))))))

(defn- fetch-remote-artifact-fallback!
  "Remote read-through fallback for Browser `artifact-get` (MCP `bitecho_storage` / `mcpBridge` / `ctl`):
   validates explicit `base_url` against trusted/loopback origins, resolves `cid` or
   `/artifact/v1/pointer?subnet=...&path=...` (EDN/JSON, fail-closed mandatory signed pointer
   verification), fetches verified blob bytes via `get-artifact-v1`, and returns UTF-8 `text`
   + `cid` matching Node/JVM `artifact-get` output."
  [node-atom cmd-map orig-resp resolve]
  (let [plan (browser/plan-remote-artifact-fallback (deref-safe node-atom) cmd-map (browser-self-origin))
        fetch-blob-by-cid!
        (fn [target-cid resolved-sub resolved-path chosen-base ptr-meta]
          (-> (get-artifact-v1 {"cid" target-cid "subnet" resolved-sub
                                "baseUrl" chosen-base "nodeAtom" node-atom})
              (.then (fn [bres]
                       (if-not (and bres (true? (gobj/get bres "ok")))
                         (res-js resolve orig-resp)
                         (let [u8 (gobj/get bres "bytes")
                               blen (if u8 (.-length u8) 0)
                               txt (when u8 (try (fressian/bytes->utf8 u8) (catch :default _ nil)))
                               b64 (when (and u8 (pos? blen) (<= blen 2097152))
                                     (try
                                       (let [chunks (js/Array.)]
                                         (loop [i 0]
                                           (when (< i blen)
                                             (.push chunks (.apply js/String.fromCharCode nil (.subarray u8 i (min blen (+ i 8192)))))
                                             (recur (+ i 8192))))
                                         (js/btoa (.join chunks "")))
                                       (catch :default _ nil)))
                               fmt (browser/format-remote-artifact-fallback-response
                                    {:target-cid target-cid :resolved-sub resolved-sub :resolved-path resolved-path
                                     :ptr-meta ptr-meta :blen blen :txt txt :b64 b64
                                     :raw-ct (gobj/get bres "contentType") :res-cid (gobj/get bres "cid")
                                     :chunked? (gobj/get bres "chunked") :manifest-cid (gobj/get bres "manifestCid")
                                     :total-sha256 (gobj/get bres "totalSha256") :transport (gobj/get bres "transport")})]
                           (when (:sig-verified? fmt)
                             (record-verified-app-pointer! (:pointer/authority ptr-meta) resolved-path (:eff-cid fmt)))
                           (res-js resolve (:response fmt))))))
              (.catch (fn [_] (res-js resolve orig-resp)))))
        try-pointer-base!
        (fn try-pointer-base! [bases sub clean-path idx saw-404? saw-non-404?]
          (if (>= idx (count bases))
            (res-js resolve (if (and saw-404? (not saw-non-404?))
                              (assoc orig-resp "http_status" 404 "not_found" true)
                              orig-resp))
            (let [b (nth bases idx)
                  ptr-url (str b "/artifact/v1/pointer?subnet=" (js/encodeURIComponent sub)
                               "&path=" (js/encodeURIComponent clean-path))]
              (-> (browser-read-auth-fetch-async! node-atom ptr-url "GET" "/artifact/v1/pointer" sub)
                  (.then (fn [pr]
                           (let [st (when pr (.-status pr))]
                             (if-not (and pr (.-ok pr))
                               (try-pointer-base! bases sub clean-path (inc idx)
                                                  (or saw-404? (= 404 st))
                                                  (or saw-non-404? (not= 404 st)))
                               (-> (.text pr)
                                   (.then (fn [ptxt]
                                            (let [raw-ptr (parse-pointer-text ptxt)
                                                  ptr-map (or (:pointer raw-ptr) raw-ptr)
                                                  vchk (when (map? ptr-map)
                                                         (core-infra/verify-fetched-artifact-pointer ptr-map sub clean-path))
                                                  verified-ptr (:pointer vchk)
                                                  target-cid (when (:ok? vchk)
                                                               (some-> (or (:pointer/target verified-ptr) (browser/kget ptr-map :pointer/target :target) (:cid raw-ptr) (:cid ptr-map))
                                                                       str str/trim not-empty))]
                                              (if target-cid
                                                (fetch-blob-by-cid! target-cid sub clean-path b verified-ptr)
                                                (try-pointer-base! bases sub clean-path (inc idx) saw-404? true)))))
                                   (.catch (fn [_] (try-pointer-base! bases sub clean-path (inc idx) saw-404? true))))))))
                  (.catch (fn [_] (try-pointer-base! bases sub clean-path (inc idx) saw-404? true)))))))]
    (case (:action plan)
      :conflict (res-js resolve (:response plan))
      :untrusted-base (resolve (js-err "untrusted-artifact-base-url"))
      :by-cid (fetch-blob-by-cid! (:cid plan) (:sub plan) (:clean-path plan) (:base plan) nil)
      :by-pointer (try-pointer-base! (:bases plan) (:sub plan) (:clean-path plan) 0 false false)
      (res-js resolve orig-resp))))

(defn- fetch-with-timeout!
  "Bounded `fetch` wrapper using `AbortController` when available (Axiom L2)."
  [url init timeout-ms]
  (if (and (exists? js/AbortController) (pos? (long (or timeout-ms 0))))
    (let [ctrl (js/AbortController.)
          timer (js/setTimeout #(.abort ctrl) (long timeout-ms))
          eff-init (js/Object.assign #js {} (or init #js {}) #js {:signal (.-signal ctrl)})]
      (-> (.fetch js/globalThis url eff-init)
          (.then (fn [res]
                   (js/clearTimeout timer)
                   res)
                 (fn [err]
                   (js/clearTimeout timer)
                   (js/Promise.reject err)))))
    (.fetch js/globalThis url init)))

(defn- execute-http-post-directory!
  "BUG-BROWSER-DIRECTORY-HTTP-PARITY: Executes `:http/post-directory` effect against
   `POST /directory/v1/<domain>/<nickname>`, committing the signed descriptor or error
   strictly via `hub-identity/commit-directory-register-outcome` (Rules 2 & 5)."
  [node-atom dir-eff exec-res cmd-map resolve]
  (let [node-snap (when node-atom @node-atom)
        explicit-base (some-> (browser/kget cmd-map "base_url" "baseUrl" "relay_url" "relay-url")
                              str str/trim not-empty)
        relay-raw (or explicit-base (:relay-url node-snap))
        plan (browser/build-directory-http-post-request
              dir-eff relay-raw
              {:self-origin (browser-self-origin)
               :explicit-base? (some? explicit-base)})
        commit-outcome!
        (fn [outcome]
          (let [cur-light (ls-of node-atom)
                committed (hub-identity/commit-directory-register-outcome cur-light exec-res outcome)]
            (when (:state committed) (swap! node-atom assoc :light-state (:state committed)) (persist-node-state! @node-atom) (notify-ui-listeners!))
            (res-js resolve (:response committed))))]
    (cond
      (not (:ok? plan))
      (commit-outcome! {:ok? false
                        :error (name (or (:error plan) :missing-relay-url-or-pop))})

      (not (exists? js/fetch))
      (commit-outcome! {:ok? false
                        :error "fetch-unavailable"})

      :else
      (let [urls (:urls plan)
            body-str (.stringify js/JSON (clj->js (:body-map plan)))
            try-url!
            (fn try-url! [idx last-outcome]
              (if (>= idx (count urls))
                (commit-outcome! (or last-outcome {:ok? false :error "directory-register-failed"}))
                (let [url (nth urls idx)]
                  (-> (fetch-with-timeout! url #js {:method "POST"
                                                    :headers #js {"Content-Type" "application/json"}
                                                    :body body-str}
                                           15000)
                      (.then (fn [res]
                               (let [status (.-status res)]
                                 (-> (.text res)
                                     (.then (fn [body-text]
                                              (let [parsed (when (ln-shared/non-blank-str? body-text)
                                                             (try (js->clj (.parse js/JSON body-text)) (catch :default _ nil)))
                                                    cls (browser/classify-directory-post-response status body-text parsed)]
                                                (if (= :commit (:action cls))
                                                  (commit-outcome! (:outcome cls))
                                                  (try-url! (inc idx) (:outcome cls))))))
                                     (.catch (fn [_]
                                               (try-url! (inc idx)
                                                         {:ok? false :status status :error "directory-register-failed"})))))))
                      (.catch (fn [err]
                                (try-url! (inc idx)
                                          {:ok? false
                                           :error (or (when err (gobj/get err "message"))
                                                      "directory-register-network-error")})))))))]
        (try-url! 0 nil)))))

(defn- fetch-remote-directory-fallback!
  "BUG-BROWSER-DIRECTORY-HTTP-PARITY: HTTP `GET /directory/v1/<domain>/<nickname>`
   read-through fallback for Browser `directory-lookup` / `get --name ...`.
   Verifies fetched descriptors strictly via `browser/commit-directory-lookup-http-outcome`
   (never weakening `verify-directory-descriptor`) and caches verified entries."
  [node-atom cmd-map orig-resp resolve]
  (let [node-snap (when node-atom @node-atom)
        plan (browser/build-directory-http-get-candidates
              cmd-map node-snap {:self-origin (browser-self-origin)})
        commit-outcome!
        (fn [outcome]
          (let [cur-light (ls-of node-atom)
                committed (browser/commit-directory-lookup-http-outcome cur-light cmd-map outcome)]
            (when (:state committed) (swap! node-atom assoc :light-state (:state committed)) (persist-node-state! @node-atom) (notify-ui-listeners!))
            (res-js resolve (or (:response committed) orig-resp))))]
    (if-not (:ok? plan)
      (commit-outcome! {:ok? false :error (name (or (:error plan) :invalid-nickname))})
      (let [urls (:urls plan)
            try-url!
            (fn try-url! [idx last-outcome]
              (if (>= idx (count urls))
                (commit-outcome! (or last-outcome {:ok? false :error "directory-entry-not-found"}))
                (let [url (nth urls idx)]
                  (-> (fetch-with-timeout! url #js {:method "GET"} 8000)
                      (.then (fn [res]
                               (let [status (.-status res)]
                                 (if (and status (<= 200 status 299))
                                   (-> (.text res)
                                       (.then (fn [body-text]
                                                ;; Axiom/Lumen M1: verify 2xx descriptor before stopping; on bad/unverified
                                                ;; mirror response, record counted diagnostic and fail over to next mirror.
                                                (let [cur-light (ls-of node-atom)
                                                      candidate (browser/commit-directory-lookup-http-outcome
                                                                 cur-light cmd-map
                                                                 {:ok? true
                                                                  :status status
                                                                  :body-text body-text
                                                                  :url url})]
                                                  (if (:ok? candidate)
                                                    (do
                                                      (when (:state candidate)
                                                        (swap! node-atom assoc :light-state (:state candidate))
                                                        (persist-node-state! @node-atom)
                                                        (notify-ui-listeners!))
                                                      (res-js resolve (:response candidate)))
                                                    (do
                                                      (when (:state candidate)
                                                        (swap! node-atom assoc :light-state (:state candidate)))
                                                      (try-url! (inc idx)
                                                                {:ok? false
                                                                 :status status
                                                                 :error (or (get-in candidate [:response "error"])
                                                                            "directory-descriptor-invalid")}))))))
                                       (.catch (fn [_]
                                                 (try-url! (inc idx)
                                                           {:ok? false :status status :error "directory-lookup-read-failed"}))))
                                   (try-url! (inc idx)
                                             {:ok? false
                                              :status status
                                              :error (if (= 404 status)
                                                       "directory-entry-not-found"
                                                       "directory-lookup-http-failed")})))))
                      (.catch (fn [_]
                                (try-url! (inc idx)
                                          {:ok? false :error "directory-lookup-network-error"})))))))]
        (try-url! 0 nil)))))

(defn- execute-tracker-live-fold!
  "ARTIFACT-DATALOG-QUERY live multi-actor tracker fold for Browser MCP bridge (`bitecho_ctl`
   `cmd: \"tracker-live-fold\"`): fetches all 4 signed actor-log pointers on `bitecho.org/dev`,
   verifies Ed25519 pointer signatures + `SHA-256 == cid` + pinned `{actor -> pubkey}` +
   persisted per-actor monotonic high-water `:prev-seqs`, folds via pure
   `bitecho.index.tracker/fold-actor-logs` + `clj-datalog`, and returns canonical EDN snapshot
   + per-actor freshness."
  [node-atom cmd-map resolve]
  (let [sub "bitecho.org/dev"
        parsed-q (browser/parse-tracker-live-fold-query cmd-map edn/read-string)
        now-ms (.now js/Date)
        prev-seqs (get-in @node-atom [:light-state :tracker-actor-high-water-seqs] {})
        fetch-one
        (fn [[actor-str path]]
          (let [optional? (contains? tracker/optional-actor-paths actor-str)]
            (js/Promise.
             (fn [res _rej]
               (fetch-remote-artifact-fallback!
                node-atom {"subnet_id" sub "path" path} {"ok" false "error" "actor-log-fetch-failed"}
                (fn [js-out]
                  (let [m (js->clj js-out)]
                    (res (if (and (true? (get m "ok")) (string? (get m "text")))
                           {:actor (keyword actor-str) :optional? optional?
                            :authority (get m "authority") :seq (get m "seq") :cid (get m "cid")
                            :log (try (edn/read-string (get m "text")) (catch :default _ nil))}
                           {:actor (keyword actor-str) :optional? optional?
                            :missing? (and optional? (true? (get m "not_found")))
                            :authority nil :seq nil :cid nil :log nil})))))))))]
    (-> (js/Promise.all (clj->js (mapv fetch-one (vec tracker/canonical-actor-paths))))
        (.then (fn [results-js]
                 (let [{:keys [next-seqs changed? response]}
                       (browser/format-tracker-live-fold-response
                        (vec (array-seq results-js))
                        {:now-ms now-ms :prev-seqs prev-seqs :parsed-q parsed-q})]
                   (when (and changed? node-atom @node-atom)
                     (swap! node-atom assoc-in [:light-state :tracker-actor-high-water-seqs] next-seqs)
                     (persist-node-state! @node-atom))
                   (res-js resolve response))))
        (.catch #(resolve (js-err (err-msg %)))))))

(defn list-pending-offers-v11
  "BIP-017a v1.1.0: Returns a Promise resolving to `{ ok: true, pendingOffers: [...] }`."
  ([] (list-pending-offers-v11 nil))
  ([opts]
   (with-opts-node opts {"pendingOffers" #js []}
     (fn [na _]
       (let [entries (mapv (fn [[k v]]
                             (let [m (if (map? v) v {:offer v})]
                               (assoc m :offerId (str (or (browser/kget m :offer-id :session-id) k)))))
                           (or (ls-get na :pending-offers) {}))]
         (js/Promise.resolve #js {"ok" true "pendingOffers" (clj->js (redact-for-js entries))}))))))

(defn open-channel-v11
  "BIP-017a v1.1.0: Opens a payment/messaging channel to `callee` and returns a Promise."
  ([callee] (open-channel-v11 callee nil))
  ([callee opts]
   (with-opts-node opts
     (fn [na opts-clj]
       (js/Promise.resolve (open-channel na callee
                                         (long (or (browser/kget opts-clj :price "price") 10))
                                         (long (or (browser/kget opts-clj :deposit "deposit") 500))))))))

(defn open-session-v11
  "BIP-017a v1.1.0: Opens an encrypted session/channel with `peer` and returns a Promise."
  ([peer] (open-session-v11 peer nil))
  ([peer opts]
   (open-channel-v11 peer opts)))

(defn accept-offer-v11
  "BIP-017a v1.1.0: Accepts an inbound channel offer and returns a Promise."
  ([offer] (accept-offer-v11 offer nil))
  ([offer opts]
   (with-opts-node opts (fn [na _] (js/Promise.resolve (accept-offer na offer))))))

(defn approve-offer-v11
  "BIP-017a v1.1.0: Approves a pending offer by `offerId` and returns a Promise."
  ([offer-id] (approve-offer-v11 offer-id nil))
  ([offer-id opts]
   (js/Promise.resolve (approve-offer-cmd offer-id opts))))

(defn deny-offer-v11
  "BIP-017a v1.1.0: Denies a pending offer by `offerId` with optional `reason` and returns a Promise."
  ([offer-id] (deny-offer-v11 offer-id "user-denied"))
  ([offer-id reason]
   (js/Promise.resolve (deny-offer-cmd offer-id reason))))

(defn register-yubikey-v11
  "BIP-017a v1.1.0: Registers a WebAuthn / YubiKey hardware anchor and returns a Promise."
  ([] (register-yubikey-v11 nil))
  ([opts]
   (js/Promise.resolve (register-yubikey opts))))

(defn recover-yubikey-v11
  "BIP-017a v1.1.0: Recovers identity from a WebAuthn / YubiKey hardware anchor and returns a Promise."
  ([] (recover-yubikey-v11 nil))
  ([opts]
   (js/Promise.resolve (recover-from-yubikey opts))))

(defn save-identity-v11
  "BIP-017a v1.1.0 + BROWSER-WEBCRYPTO-EPHEMERAL-GAP: Explicitly persists sanitized active node
   identity & state to IndexedDB and wraps any active non-WebAuthn private key under a
   non-extractable WebCrypto AES-GCM-256 `CryptoKey` via `save-state-to-indexed-db`."
  ([] (save-identity-v11 nil))
  ([opts]
   (with-opts-node opts
     (fn [na _]
       (let [pk (or (:pubkey @na) (ls-get na :pubkey))]
         (-> (save-state-to-indexed-db na)
             (.then (fn [res] #js {"ok" true "pubkey" pk "idb_wrapped" (boolean (when res (gobj/get res "idb_wrapped")))}))
             (.catch (fn [e] #js {"ok" false "pubkey" pk "error" (err-msg e)}))))))))

(defn- concat-uint8-arrays
  "Concatenates a vector of Uint8Arrays into a single Uint8Array."
  [chunks-vec total-bytes]
  (let [out (js/Uint8Array. (long total-bytes))]
    (loop [idx 0
           offset 0]
      (if (< idx (count chunks-vec))
        (let [^js/Uint8Array arr (nth chunks-vec idx)]
          (.set out arr offset)
          (recur (inc idx) (+ offset (.-length arr))))
        out))))

(defn get-chunked-artifact-v11
  "BIP-017a v1.1.0: Fetches, verifies per-chunk SHA-256, and streams incremental SHA-256
   for a chunked large artifact identified by `manifestCid` using the pure Sans-IO
   `bitecho.storage.chunk-fetch` state machine.
   Supports `opts`:
   - `mirrors` / `baseUrls` (default `browser-cli/default-artifact-base-urls`)
   - `concurrency` (clamped to `chunk-const/max-fetch-concurrency-940mb`)
   - `maxBytes` (optional hard total-bytes cap)
   - `manifest` (optional pre-fetched manifest map/object)
   - `envelope` (optional detached owner envelope for signature verification)
   - `fetchFn` (optional custom `(fn [url] -> Promise<Response>)` for testing)."
  ([manifest-cid] (get-chunked-artifact-v11 manifest-cid nil))
  ([manifest-cid opts]
   (let [opts-clj (js-params->clj-map opts)
         na (resolve-node-atom opts-clj)
         {:keys [raw-cid valid-cid? mirrors concurrency max-bytes pre-manifest envelope]}
         (browser/parse-chunked-artifact-opts manifest-cid opts-clj browser-cli/default-artifact-base-urls)
         fetch-fn (or (browser/kget opts-clj :fetch-fn "fetchFn") (when (exists? js/fetch) js/fetch))
         emit-diag! (fn [d]
                      (when (deref-safe na)
                        (emit-browser-event! na (assoc d :type "diagnose" :timestamp-ms (.now js/Date)))))]
     (if-not valid-cid?
       (do
         (emit-diag! {:kind :invalid-cid :reason (str "invalid-manifest-cid:" raw-cid)})
         (js/Promise.resolve #js {"ok" false "error" "invalid-cid" "manifestCid" raw-cid}))
       (let [load-manifest-promise
             (if (some? pre-manifest)
               (js/Promise.resolve {:ok? true :manifest (if (map? pre-manifest) pre-manifest (js->clj pre-manifest))})
               (if-not fetch-fn
                 (js/Promise.resolve {:ok? false :error "fetch-unavailable"})
                 (js/Promise.
                  (fn [resolve _reject]
                    (letfn [(try-m [idx last-err]
                              (if (>= idx (count mirrors))
                                (resolve {:ok? false :error (or last-err "manifest-fetch-failed")})
                                (let [m-path (str "/artifact/v1/blob/" raw-cid)
                                      url (str (str/replace (nth mirrors idx) #"/+$" "") m-path)]
                                  (-> (browser-read-auth-fetch-async! na url "GET" m-path "" nil fetch-fn)
                                      (.then (fn [resp]
                                               (if (and resp (.-ok resp))
                                                 (-> (.json resp)
                                                     (.then (fn [j] (resolve {:ok? true :manifest (js->clj j)})))
                                                     (.catch (fn [e] (try-m (inc idx) (str e)))))
                                                 (try-m (inc idx) (str "http-" (when resp (.-status resp)))))))
                                      (.catch (fn [e] (try-m (inc idx) (str e))))))))]
                      (try-m 0 nil))))))]
         (.then
          load-manifest-promise
          (fn [mres]
            (if-not (:ok? mres)
              (js/Promise.resolve #js {"ok" false "error" (str (:error mres)) "manifestCid" raw-cid})
              (let [v-res (browser/validate-chunked-artifact-manifest
                           {:raw-cid raw-cid
                            :manifest (:manifest mres)
                            :max-bytes max-bytes
                            :envelope-clj (when (some? envelope) (opts-obj->clj envelope))
                            :mirrors mirrors
                            :concurrency concurrency
                            :has-fetch? (some? fetch-fn)})]
                (if-not (:ok? v-res)
                  (do
                    (doseq [e (:diagnostics v-res)] (emit-diag! e))
                    (p-js (merge {"ok" false "error" (:error v-res) "manifestCid" raw-cid} (:extra v-res))))
                  (let [init-res (:init-res v-res)]
                    (js/Promise.
                     (fn [resolve _reject]
                       (let [fetch-id (:artifact-fetch-seq (swap! browser-runtime-atom update :artifact-fetch-seq inc))
                             fetch-atom (server-shared/init-atom-cursor!
                                         browser-runtime-atom [:artifact-fetches fetch-id]
                                         {:st (:state init-res)
                                          :pool (relay-pool/init-relay-pool mirrors {:generation 1})
                                          :staged-bytes {}
                                          :ordered-chunks []
                                          :done? false})]
                         (letfn [(finish! [res-obj]
                                   (let [was-done? (volatile! true)]
                                     (swap! browser-runtime-atom
                                            (fn [rt]
                                              (let [cur (get-in rt [:artifact-fetches fetch-id])]
                                                (vreset! was-done? (or (nil? cur) (true? (:done? cur))))
                                                (update rt :artifact-fetches dissoc fetch-id))))
                                     (when-not @was-done?
                                       (resolve res-obj))))
                                 (record-pool-event! [ev]
                                   (let [effs-box (volatile! [])]
                                     (swap! browser-runtime-atom
                                            (fn [rt]
                                              (if-let [cur (get-in rt [:artifact-fetches fetch-id])]
                                                (let [[p' effs] (relay-pool/transition (:pool cur) ev)]
                                                  (vreset! effs-box effs)
                                                  (assoc-in rt [:artifact-fetches fetch-id :pool] p'))
                                                rt)))
                                     (doseq [d @effs-box] (emit-diag! d))))
                                 (dispatch-ev! [ev]
                                   (let [[ns next-effs] (chunk-fetch/transition (:st @fetch-atom) ev)]
                                     (swap! fetch-atom assoc :st ns)
                                     (run-effects! next-effs)))
                                 (record-http-error! [mirror pool-gen gen idx status reason]
                                   (record-pool-event! {:type :request-failed :url mirror :status status
                                                        :error reason :chunk-idx idx :generation pool-gen
                                                        :now-ms (.now js/Date)})
                                   (dispatch-ev! {:type :chunk-http-error :generation gen :index idx
                                                  :mirror mirror :status status :reason reason}))
                                 (run-effects! [effs]
                                   (doseq [eff effs]
                                     (when (and @fetch-atom (not (:done? @fetch-atom)))
                                       (case (:type eff)
                                         :diagnose (emit-diag! eff)

                                         :emit
                                         (let [{:keys [st pool ordered-chunks]} @fetch-atom
                                               assembled (when (= :chunked-artifact-complete (:event eff))
                                                           (concat-uint8-arrays ordered-chunks (:total-bytes st)))
                                               res-map (browser/format-chunked-artifact-emit-result eff st pool nil)]
                                           (when res-map
                                             (let [js-obj (clj->js (dissoc res-map "bytes"))]
                                               (when assembled (gobj/set js-obj "bytes" assembled))
                                               (finish! js-obj))))

                                         :fetch-chunk
                                         (let [{:keys [index cid generation]} eff
                                               now-ms (.now js/Date)
                                               cur-pool (:pool @fetch-atom)
                                               mirror (or (relay-pool/select-healthy-relay cur-pool now-ms #{}) (:mirror eff))
                                               pool-gen (:generation cur-pool)
                                               c-path (str "/artifact/v1/blob/" cid)
                                               url (str (str/replace mirror #"/+$" "") c-path)]
                                           (-> (browser-read-auth-fetch-async! na url "GET" c-path "" nil fetch-fn)
                                               (.then (fn [resp]
                                                        (if (and resp (.-ok resp))
                                                          (-> (.arrayBuffer resp)
                                                              (.then (fn [ab]
                                                                       (let [u8 (js/Uint8Array. ab)
                                                                             actual-cid (crypto/sha256-hex u8)
                                                                             done-ms (.now js/Date)]
                                                                         (record-pool-event! {:type :request-ok :url mirror
                                                                                              :rtt-ms (max 0 (- done-ms now-ms))
                                                                                              :generation pool-gen :now-ms done-ms})
                                                                         (swap! fetch-atom assoc-in [:staged-bytes index] u8)
                                                                         (dispatch-ev! {:type :chunk-fetched :generation generation :index index
                                                                                        :mirror mirror :cid actual-cid :size (.-length u8)})))))
                                                          (let [status (if resp (.-status resp) 0)]
                                                            (record-http-error! mirror pool-gen generation index status (str "http-" status))))))
                                               (.catch (fn [err]
                                                         (record-http-error! mirror pool-gen generation index 0 (str (or (when err (.-message err)) err "fetch-error")))))))

                                         :digest-chunk
                                         (let [{:keys [index generation cid]} eff
                                               u8 (get-in @fetch-atom [:staged-bytes index])]
                                           (if (and u8 (= (crypto/sha256-hex u8) cid))
                                             (do
                                               (swap! fetch-atom #(-> % (update :ordered-chunks conj u8) (update :staged-bytes dissoc index)))
                                               (dispatch-ev! {:type :digest-result :generation generation :index index :ok? true}))
                                             (dispatch-ev! {:type :digest-result :generation generation :index index :ok? false :reason "staged-chunk-missing-or-corrupt"})))

                                         :digest-final
                                         (let [{:keys [st ordered-chunks]} @fetch-atom
                                               assembled (concat-uint8-arrays ordered-chunks (:total-bytes st))]
                                           (dispatch-ev! {:type :digest-final :generation (:generation eff) :sha256 (crypto/sha256-hex assembled)}))

                                         nil))))]
                           (let [[st1 start-effs] (chunk-fetch/transition (:st @fetch-atom) {:type :start :generation 1})]
                             (swap! fetch-atom assoc :st st1)
                             (run-effects! (into (:effects init-res) start-effs))))))))))))))))))

(defn- record-browser-backup-diag!
  [na reason detail]
  (when na
    (inc-ls-diag! na reason)
    (swap! na update-in [:diagnostics reason] inc0))
  {:effect :diagnose :reason reason :detail detail})

(defn- parse-browser-kem-seq
  [raw]
  (when (some? raw)
    (let [parsed (cond
                   (integer? raw) (long raw)
                   (and (string? raw) (re-matches #"[0-9]+" (str/trim raw)))
                   (js/parseInt (str/trim raw) 10)
                   :else nil)]
      (if (and (some? parsed) (pos? parsed))
        parsed
        :invalid))))

(defn hydrate-browser-kem-member-keys!
  "FOLLOWUP-BROWSER-KEM-PROVISIONING-AND-UNLOCK & FIX-PRE-UNLOCK-KEYBOX-HYDRATION:
   Deterministically re-hydrates in-memory `:kem-member-keys` (and public `[:light-state :kem-keys]`)
   on `na` from the unlocked browser `IKeyProvider` whenever the browser keypair is unlocked or
   persisted public `[:light-state :kem-keys]` exists. Auto-derives deterministic `kem_seq: 1`
   on fresh/upgraded YubiKey unlock without requiring manual `provisionKemKeys()`.
   Never persists private KEM keys to IndexedDB/localStorage."
  [na]
  (when (deref-safe na)
    (let [node @na
          existing-kem (get-in node [:light-state :kem-keys])
          provider (active-browser-key-provider node)
          unlocked? (not= :webauthn-locked (kp/security-tier provider))]
      (when (or unlocked? (map? existing-kem))
        (let [pub-hex (or (get-in node [:light-state :pubkey])
                          (when-let [pk (kp/public-key provider)]
                            (kp/pubkey-hex->spki-hex pk)))
              res (kp/derive-deterministic-kem-keys-from-provider
                   {:key-provider provider
                    :member-id pub-hex
                    :existing-kem-keys (when (map? existing-kem) existing-kem)
                    :rotate? false})]
          (if (:ok? res)
            (do
              (swap! na (fn [curr]
                          (cond-> (assoc curr :kem-member-keys (:member-keys res))
                            (map? (:kem-keys res))
                            (assoc-in [:light-state :kem-keys] (:kem-keys res)))))
              res)
            (do
              (when-let [diag (:diagnose res)]
                (inc-ls-diag! na (or (:reason diag) :kem-hydrate-failed)))
              ;; Self-heal stale ephemeral/mismatched [:light-state :kem-keys] on an unlocked provider
              ;; while preserving the counted :kem-keys-mismatch diagnostic (Rule 5).
              (if (and unlocked? (= :kem-keys-mismatch (:error res)))
                (let [target-seq (let [s (when (map? existing-kem)
                                           (browser/kget existing-kem :kem/seq :kem-seq :kem_seq))]
                                   (if (and (integer? s) (pos? (long s))) (long s) 1))
                      healed (kp/derive-deterministic-kem-keys-from-provider
                              {:key-provider provider
                               :member-id pub-hex
                               :existing-kem-keys nil
                               :kem-seq target-seq
                               :rotate? false})]
                  (if (:ok? healed)
                    (do
                      (swap! na (fn [curr]
                                  (cond-> (assoc curr :kem-member-keys (:member-keys healed))
                                    (map? (:kem-keys healed))
                                    (assoc-in [:light-state :kem-keys] (:kem-keys healed)))))
                      (persist-na! na)
                      healed)
                    res))
                res))))))))

(defn- browser-provision-kem-keys-impl!
  [verb default-rotate? opts-js]
  (let [opts (opts-obj->clj opts-js)
        na (or (browser/kget opts :node-atom :nodeAtom) @active-node-atom)]
    (if-not (deref-safe na)
      (node-not-initialized-promise {"cmd" verb})
      (let [node @na
            provider (active-browser-key-provider node)
            rotate? (boolean (or default-rotate?
                                 (true? (:rotate opts))
                                 (true? (get opts "rotate"))))
            raw-seq (browser/kget opts :kem-seq :kem_seq :kemSeq "kem_seq" "kem-seq")
            parsed-seq (parse-browser-kem-seq raw-seq)
            pub-hex (or (get-in node [:light-state :pubkey])
                        (when-let [pk (kp/public-key provider)]
                          (kp/pubkey-hex->spki-hex pk)))
            existing-kem (get-in node [:light-state :kem-keys])
            res (if (= :invalid parsed-seq)
                  {:ok? false
                   :error :invalid-kem-seq
                   :diagnose {:effect :diagnose :reason :invalid-kem-seq}}
                  (kp/derive-deterministic-kem-keys-from-provider
                   (cond-> {:key-provider provider
                            :member-id pub-hex
                            :existing-kem-keys existing-kem
                            :rotate? rotate?}
                     (some? parsed-seq) (assoc :kem-seq parsed-seq))))]
        (if-not (:ok? res)
          (let [reason (or (get-in res [:diagnose :reason]) (:error res) :kem-provision-failed)]
            (inc-ls-diag! na reason)
            (p-js {"ok" false
                   "cmd" verb
                   "error" (name (or (:error res) :kem-provision-failed))
                   "diagnose" {"effect" "diagnose" "reason" (name reason)}}))
          (let [kem-pub (:kem-keys res)
                wire-kem (sb/kem-keys->wire-map kem-pub)]
            (swap! na
                   (fn [curr]
                     (-> curr
                         (assoc-in [:light-state :kem-keys] kem-pub)
                         (assoc :kem-member-keys (:member-keys res)))))
            (persist-na! na)
            (notify-ui-listeners!)
            (p-js {"ok" true
                   "cmd" verb
                   "provisioned" true
                   "modified" (boolean (:modified? res))
                   "already_provisioned" (boolean (:already-provisioned? res))
                   "rotated" (boolean (:rotated? res))
                   "keystore_security_tier" (name (kp/security-tier provider))
                   "kem_keys" wire-kem})))))))

(defn provision-kem-keys!
  "Provisions static hybrid X25519 + ML-KEM-768 keys deterministically from the unlocked
   browser key provider (YubiKey WebAuthn PRF, WebCrypto, or memory keystore). Idempotent
   when already provisioned unless `{:rotate true}` is passed. Returns a JS Promise."
  [& [opts-js]]
  (browser-provision-kem-keys-impl! "provision-kem-keys" false opts-js))

(defn rotate-kem-keys!
  "Rotates static hybrid X25519 + ML-KEM-768 keys to the next monotonic `:kem/seq` (or
   explicit strictly greater `:kemSeq` / `:kem_seq`) from the unlocked browser key provider.
   Returns a JS Promise."
  [& [opts-js]]
  (browser-provision-kem-keys-impl! "rotate-kem-keys" true opts-js))

(defn- browser-backup-status-v1
  []
  (let [na @active-node-atom
        node (when na @na)
        st (or (:light-state node) {})
        tier (detect-browser-keystore-tier node)
        pk (kp/normalize-pubkey-hex (:pubkey st))
        q-ids (vec (sort (keep (fn [[sid s]] (when (:quarantined? s) (str sid))) (:sessions st))))]
    (p-js {"ok" (some? node)
           "schema" backup/backup-schema-version
           "path" (when pk (backup/backup-pointer-path pk))
           "backup_seq" (long (or (:backup-seq st) 0))
           "last_cid" (:backup-last-cid st)
           "petnames" (count (or (:petnames st) {}))
           "petname_tombstones" (count (or (:petname-tombstones st) {}))
           "quarantined_sessions" (count q-ids)
           "quarantined_session_ids" q-ids
           "keystore_security_tier" (name tier)})))

(def browser-artifact-base-url
  "Canonical alias for `browser/browser-artifact-base-url`."
  browser/browser-artifact-base-url)

(defn- make-browser-async-signer!
  [provider]
  (when provider
    (fn [sb cb]
      (let [done? (volatile! false)
            finish! (fn [r] (when-not @done? (vreset! done? true) (cb r)))]
        (-> (js/Promise.resolve (kp/sign-async provider sb))
            (.then (fn [sig]
                     (if (and (some? sig) (fressian/bytes? sig))
                       (finish! {:ok? true :sig sig})
                       (finish! {:ok? false :error (or (when (map? sig) (:error sig)) :invalid-signature-bytes)}))))
            (.catch (fn [e]
                      (finish! {:ok? false :error (or (when e (.-message e)) :sign-rejected)}))))))))

(defn- ensure-browser-storage-voucher-snapshot-async!
  "Wave 40 D1 + Lumen 710 #2 + Bug B1: Awaits async Spend-DAC voucher provisioning bound to
   `:holder-id` for non-extractable providers when `rpc-sk` is nil, caching in `:spend-dacs`."
  [na provider op rpc-pk rpc-sk explicit-v explicit-did]
  (if (or rpc-sk explicit-v explicit-did (nil? provider))
    (js/Promise.resolve (ensure-browser-storage-voucher-snapshot! na op rpc-pk rpc-sk explicit-v explicit-did nil))
    (let [node-snap (when na @na)
          ls (let [x (or (:light-state node-snap) node-snap)] (when (map? x) x))
          eff-ep (browser/best-known-browser-epoch node-snap)
          eff-holder (or (:principal-id (browser/resolve-browser-principal-summary node-snap rpc-pk)) rpc-pk)
          prep (transport-rpc/prepare-self-signed-storage-voucher-unsigned
                (or ls {})
                {:op op :pubkey-hex rpc-pk :holder-id eff-holder :current-epoch eff-ep
                 :dac-id-prefix "vdac-browser-storage"})
          fail-snap #(do (record-browser-backup-diag! na :storage-voucher-async-sign-failed {:op op})
                         (commit-browser-storage-voucher! na ls eff-ep nil eff-holder))]
      (if-not (and (:ok? prep) (:needs-sign? prep))
        (js/Promise.resolve (commit-browser-storage-voucher! na ls eff-ep prep eff-holder))
        (-> (try (js/Promise.resolve (kp/sign-async provider (:signing-bytes prep))) (catch :default _ (js/Promise.resolve nil)))
            (.then #(if (and % (fressian/bytes? %) (= 64 (fressian/count-bytes %)))
                      (commit-browser-storage-voucher! na ls eff-ep (transport-rpc/finalize-self-signed-storage-voucher (or ls {}) prep % nil) eff-holder)
                      (fail-snap)))
            (.catch (fn [_] (fail-snap))))))))

(defn- make-browser-wire-rpc-sender!
  [na peer-id timeout-ms]
  (when (and na peer-id)
    (fn [wire-bytes rpc-req cb]
      (-> (send-wire-rpc-bytes! na peer-id wire-bytes rpc-req (or timeout-ms 10000))
          (.then (fn [wres]
                   (if (:rpc-res wres)
                     (cb {:ok? true :rpc-res (:rpc-res wres)})
                     (cb {:ok? false :error (or (:error wres) :wire-rpc-failed)}))))
          (.catch (fn [e]
                    (cb {:ok? false :error (or (when e (.-message e)) :wire-rpc-failed)})))))))

(defn- run-browser-backup-storage-rpc!
  "Shared WebRTC-first + async-sign Storage RPC runner for browser backup publish & restore."
  [{:keys [na provider op pk sk opts relay-base st rpc-fn! on-ok on-payment-err on-fallback]}]
  (let [explicit-v (browser/kget opts :voucher :voucher_id)
        explicit-did (browser/kget opts :spend-dac-id :spend_dac_id :spendDacId)
        open-peer (browser/select-open-storage-rpc-peer (open-mesh-peer-ids na) (assoc opts :relay-url relay-base))
        wire-sender! (make-browser-wire-rpc-sender! na open-peer (browser/kget opts :timeout-ms :timeoutMs))
        rpc-io (cond-> {:send-http-rpc! browser-http-rpc-sender!}
                 wire-sender! (assoc :send-wire-rpc! wire-sender!)
                 (and (nil? sk) provider) (assoc :sign-bytes-async! (make-browser-async-signer! provider)))]
    (hydrate-browser-live-mldsa65! na)
    (-> (js/Promise.all
         #js [(ensure-browser-storage-voucher-snapshot-async! na provider op pk sk explicit-v explicit-did)
              (ensure-browser-mldsa65-pk-sig! na)])
        (.then
         (fn [pair]
           (let [{:keys [state-snap eff-ep]} (aget pair 0)]
             (js/Promise.
              (fn [resolve reject]
                (let [rpc-ctx (browser/build-browser-storage-rpc-opts
                               (when (deref-safe na) @na)
                               {:pubkey-hex pk
                                :privkey-bytes sk
                                :relay-url relay-base
                                :relay-only? (boolean (browser/kget opts :relay-only? :relayOnly))
                                :wire-available? (boolean wire-sender!)
                                :current-epoch eff-ep
                                :state-snapshot (or state-snap
                                                    (select-keys st (into [:epoch :spend-dacs :faucet-spend-dacs]
                                                                          ln-shared/env2-snapshot-keys)))})]
                  (rpc-fn!
                   {:voucher explicit-v :spend-dac-id explicit-did}
                   rpc-ctx
                   rpc-io
                   (fn [rpc-res]
                     (if-some [ok-val (on-ok rpc-res)]
                       (resolve ok-val)
                       (if (ln-shared/storage-rpc-payment-or-enforce-error? rpc-res)
                         (resolve (on-payment-err rpc-res))
                         (-> (on-fallback (name (or (:error rpc-res) :storage-rpc-transport-error)))
                             (.then resolve)
                             (.catch reject)))))))))))))))

(defn- browser-backup-put-v1
  [& [opts-js]]
  (let [na @active-node-atom
        opts (opts-obj->clj opts-js)]
    (if-not na
      (canonical-node-not-initialized-promise)
      (let [node @na
            provider (active-browser-key-provider node)
            st (or (:light-state node) {})
            next-seq (inc (long (or (:backup-seq st) 0)))
            {:keys [sub-id relay-base]} (browser/resolve-backup-endpoint opts node)
            prep (backup/prepare-encrypted-backup-unsigned {:key-provider provider
                                                            :state st
                                                            :subnet-id sub-id
                                                            :slot (or (:slot opts) backup/default-backup-slot)
                                                            :seq next-seq
                                                            :node-role :browser
                                                            :now-ms (.now js/Date)})
            fail-err! (fn [diag-reason err-kw detail & [diag-extra]]
                        (let [err (errors/canonical-error err-kw detail)]
                          (record-browser-backup-diag! na (or diag-reason (:error err)) (merge detail diag-extra))
                          (clj->js (errors/canonical-error->wire err))))]
        (if-not (:ok? prep)
          (js/Promise.resolve (fail-err! nil (:error prep) {:stage "backup-pack"}))
          (let [fetch-fn (gobj/get js/globalThis "fetch")
                auth-ctx (resolve-browser-read-auth-context na provider)
                own-pk (or (:pk auth-ctx) (kp/public-key provider))
                rpc-sk (:sk auth-ctx)
                can-rpc? (and (string? own-pk)
                              (not (str/blank? own-pk))
                              (or (some? rpc-sk) (some? provider)))
                fail-fetch-unavail! #(js/Promise.resolve
                                      (fail-err! :backup-publish-failed :storage-publish-failed {:stage "blob"} {:stage :blob :error "fetch-unavailable"}))]
            (if-not (or can-rpc? (fn? fetch-fn))
              (fail-fetch-unavail!)
              (-> (js/Promise.resolve (kp/sign-async provider (:pointer-signing-bytes prep)))
                  (.then (fn [ptr-sig]
                           (let [packed (backup/finalize-encrypted-backup-pointer prep ptr-sig)]
                             (if-not (:ok? packed)
                               (fail-err! nil (:error packed) {:stage "backup-pack"})
                               (let [{:keys [blob pointer]} packed
                                     finish-ok! (fn [transport]
                                                  (swap! na update :light-state assoc
                                                         :backup-seq next-seq
                                                         :backup-last-cid (:cid packed)
                                                         :backup-path (:path packed))
                                                  (clj->js (browser/format-backup-put-success next-seq packed transport)))
                                     legacy-backup!
                                     (fn [fallback-reason]
                                       (record-browser-backup-diag! na :backup-put-legacy-http-fallback {:reason fallback-reason})
                                       (if-not (fn? fetch-fn)
                                         (fail-fetch-unavail!)
                                         (let [blob-ts (.now js/Date)
                                               blob-ep (browser-synced-epoch na)
                                               blob-auth-bytes (if blob-ep
                                                                 (core-infra/http-blob-auth-v2-signing-bytes (:blob/cid blob) blob-ep)
                                                                 (core-infra/http-blob-auth-signing-bytes (:blob/cid blob) blob-ts))]
                                           (-> (js/Promise.resolve (kp/sign-async provider blob-auth-bytes))
                                               (.then (fn [blob-sig]
                                                        (let [sig-chk (browser/validate-backup-blob-sig blob-sig)]
                                                          (if-not (:ok? sig-chk)
                                                            (fail-err! :backup-publish-failed (:error-kw sig-chk)
                                                                       {:stage "blob-auth"} {:stage :blob-auth :error (name (:error-kw sig-chk))})
                                                            (let [blob-headers (clj->js (browser/build-backup-blob-upload-headers blob own-pk blob-ep blob-ts (:sig sig-chk)))]
                                                              (-> (fetch-fn (str relay-base "/artifact/v1/blob") (js-obj "method" "POST" "headers" blob-headers "body" (:blob/bytes blob)))
                                                                  (.then (fn [resp]
                                                                           (if-not (boolean (gobj/get resp "ok"))
                                                                             (fail-err! :backup-publish-failed :storage-publish-failed {:stage "blob" :status (gobj/get resp "status")} {:stage :blob})
                                                                             (let [ptr-body (.stringify js/JSON (clj->js (browser/build-legacy-backup-pointer-body pointer)))
                                                                                   ptr-headers (js-obj "Content-Type" "application/json; charset=utf-8" "X-Bitecho-Pubkey" own-pk)]
                                                                               (-> (fetch-fn (str relay-base "/artifact/v1/pointer") (js-obj "method" "POST" "headers" ptr-headers "body" ptr-body))
                                                                                   (.then (fn [p-resp]
                                                                                            (if-not (boolean (gobj/get p-resp "ok"))
                                                                                              (fail-err! :backup-publish-failed :storage-publish-failed {:stage "pointer" :status (gobj/get p-resp "status")} {:stage :pointer})
                                                                                              (finish-ok! nil)))))))))))))))))))]
                                 (if can-rpc?
                                   (run-browser-backup-storage-rpc!
                                    {:na na :provider provider :op :blob-put-chunk :pk own-pk :sk rpc-sk
                                     :opts opts :relay-base relay-base :st st
                                     :rpc-fn! (fn [{:keys [voucher spend-dac-id]} rpc-ctx rpc-io cb]
                                                (ln-shared/storage-rpc-put-artifact!
                                                 nil
                                                 {:blob blob :pointer pointer :subnet (or (:pointer/subnet pointer) sub-id)
                                                  :voucher voucher :spend-dac-id spend-dac-id}
                                                 rpc-ctx rpc-io cb))
                                     :on-ok (fn [rpc-res] (when (:ok? rpc-res) (finish-ok! (:transport rpc-res))))
                                     :on-payment-err (fn [rpc-res]
                                                       (let [pe (browser/format-backup-put-payment-error
                                                                 rpc-res (browser/storage-rpc-error->http-status rpc-res))]
                                                         (record-browser-backup-diag! na :backup-publish-failed (:diag-detail pe))
                                                         (clj->js (:wire pe))))
                                     :on-fallback legacy-backup!})
                                   (legacy-backup! "missing-signing-credentials")))))))
                  (.catch (fn [e]
                            (let [msg (err-msg e)]
                              (fail-err! :backup-publish-failed :storage-publish-failed {:detail msg} {:stage :network :error msg}))))))))))))

(defn- apply-browser-backup-restore!
  [na provider st blob ptr opts]
  (let [unpacked (backup/unpack-encrypted-backup {:key-provider provider
                                                  :blob blob
                                                  :pointer ptr
                                                  :slot (:slot opts)
                                                  :min-expected-seq (browser/kget opts :min-expected-seq :min_expected_seq :minExpectedSeq)})]
    (if-not (:ok? unpacked)
      (do
        (record-browser-backup-diag! na (:error unpacked) {:stage :backup-restore})
        (js-err (name (:error unpacked))))
      (let [obs-hwm (browser/kget opts :observed-hwm :observed_hwm :observedHwm)
            merged (backup/merge-restored-state st (:payload unpacked) obs-hwm)
            next-node (swap! na assoc :light-state (:state merged))]
        (persist-node-state! next-node)
        (doseq [e (:effects merged) :when (= :diagnose (:effect e))]
          (record-browser-backup-diag! na (:reason e) e))
        (clj->js (browser/format-backup-restore-success unpacked merged))))))

(defn- browser-backup-restore-v1
  [& [opts-js]]
  (let [na @active-node-atom
        opts (opts-obj->clj opts-js)]
    (if-not na
      (canonical-node-not-initialized-promise)
      (let [node @na
            provider (active-browser-key-provider node)
            st (or (:light-state node) {})
            own-pk (kp/public-key provider)
            plan (browser/plan-backup-restore-request node opts own-pk)]
        (case (:mode plan)
          :inline
          (js/Promise.resolve (apply-browser-backup-restore! na provider st (:blob plan) (:pointer plan) opts))

          :hardware-unlock-required
          (do
            (record-browser-backup-diag! na :hardware-unlock-required {:stage :backup-restore})
            (p-js (:wire plan)))

          :remote
          (let [{:keys [path sub-id relay-base]} plan
                fetch-fn (gobj/get js/globalThis "fetch")
                fail-r! (fn [diag-k err-s diag-extra wire-extra]
                          (record-browser-backup-diag! na diag-k diag-extra)
                          (clj->js (merge {"ok" false "error" err-s} wire-extra)))
                list-url (str relay-base "/artifact/v1/list?subnet=" (js/encodeURIComponent (str sub-id))
                              "&prefix=" (js/encodeURIComponent path))]
            (if-not (fn? fetch-fn)
              (js/Promise.resolve (fail-r! :backup-restore-fetch-unavailable "fetch-unavailable" {:stage :backup-restore} nil))
              (-> (browser-read-auth-fetch-async! na list-url "GET" "/artifact/v1/list" (str sub-id) provider fetch-fn)
                  (.then (fn [resp]
                           (if-not (boolean (gobj/get resp "ok"))
                             (let [st-c (gobj/get resp "status")]
                               (fail-r! :backup-restore-failed "backup-pointer-fetch-failed" {:stage :list :status st-c} {"status" st-c}))
                             (.then (.call (gobj/get resp "json") resp)
                                    (fn [data-js]
                                      (let [ptrs (js->clj (gobj/get data-js "pointers") :keywordize-keys false)
                                            matched (some #(when (= path (get % "path")) %) ptrs)]
                                        (if-not matched
                                          (fail-r! :backup-not-found "backup-not-found" {:path path} {"path" path})
                                          (let [{:keys [cid pointer]} (browser/backup-list-match->pointer-map matched sub-id)
                                                auth-ctx (resolve-browser-read-auth-context na provider)
                                                rpc-pk (or (:pk auth-ctx) own-pk)
                                                rpc-sk (:sk auth-ctx)
                                                can-rpc? (and (string? rpc-pk) (not (str/blank? rpc-pk))
                                                              (or (some? rpc-sk) (some? provider)))
                                                legacy-blob-fetch!
                                                (fn [fallback-reason]
                                                  (record-browser-backup-diag! na :backup-restore-legacy-http-fallback
                                                                               {:reason fallback-reason :cid cid})
                                                  (let [blob-path (str "/artifact/v1/blob/" cid)
                                                        blob-url (str relay-base blob-path "?subnet=" (js/encodeURIComponent (str sub-id)))]
                                                    (-> (browser-read-auth-fetch-async! na blob-url "GET" blob-path (str sub-id) provider fetch-fn)
                                                        (.then (fn [b-resp]
                                                                 (if-not (boolean (gobj/get b-resp "ok"))
                                                                   (let [st-c (gobj/get b-resp "status")]
                                                                     (fail-r! :backup-restore-failed "backup-blob-fetch-failed" {:stage :blob :status st-c} {"status" st-c}))
                                                                   (.then (.call (gobj/get b-resp "arrayBuffer") b-resp)
                                                                          (fn [ab]
                                                                            (apply-browser-backup-restore!
                                                                             na provider st
                                                                             {:blob/cid cid
                                                                              :blob/media-type "application/x-bitecho-e2ee-fressian"
                                                                              :blob/bytes (js/Uint8Array. ab)}
                                                                             pointer opts)))))))))]
                                            (if can-rpc?
                                              (run-browser-backup-storage-rpc!
                                               {:na na :provider provider :op :blob-get-chunk :pk rpc-pk :sk rpc-sk
                                                :opts opts :relay-base relay-base :st st
                                                :rpc-fn! (fn [{:keys [voucher spend-dac-id]} rpc-ctx rpc-io cb]
                                                           (ln-shared/storage-rpc-get-blob!
                                                            nil
                                                            {:cid cid :subnet (or (:pointer/subnet pointer) sub-id)
                                                             :voucher voucher :spend-dac-id spend-dac-id}
                                                            rpc-ctx rpc-io cb))
                                                :on-ok (fn [rpc-res]
                                                         (when (and (:ok? rpc-res) (some? (:bytes rpc-res)))
                                                           (apply-browser-backup-restore!
                                                            na provider st
                                                            {:blob/cid cid
                                                             :blob/media-type (or (:media-type rpc-res) "application/x-bitecho-e2ee-fressian")
                                                             :blob/bytes (:bytes rpc-res)}
                                                            pointer opts)))
                                                :on-payment-err (fn [rpc-res]
                                                                  (let [pe (browser/format-backup-restore-payment-error rpc-res)]
                                                                    (record-browser-backup-diag! na :backup-restore-failed
                                                                                                 {:stage :blob :status (:status pe) :error (:error-name pe)})
                                                                    (clj->js (:wire pe))))
                                                :on-fallback legacy-blob-fetch!})
                                              (legacy-blob-fetch! "missing-signing-credentials"))))))))))
                  (.catch (fn [e]
                            (let [msg (err-msg e)]
                              (fail-r! :backup-restore-failed "backup-restore-failed" {:stage :network :error msg} {"detail" msg}))))))))))))

(defn- reconnect-browser-node!
  "Wave 13A: Tears down ALL active direct P2P and mesh RTCPeerConnections + RTCDataChannels
   + timers cleanly (bumping generations) before re-dialing the mesh."
  [opts]
  (when-let [na @active-node-atom]
    (teardown-all-mesh-and-p2p! na "reconnect-teardown")
    (swap! na assoc :active-channels {} :relay-poll-timer nil))
  (js/Promise.resolve (connect-mesh opts)))

(defn- format-sign-async-result-js
  "Formats a `kp/sign-async` outcome map or signature bytes into the canonical JS payload."
  ([provider sig-or-err] (format-sign-async-result-js provider sig-or-err nil))
  ([provider sig-or-err extra]
   (if (and (map? sig-or-err) (false? (:ok? sig-or-err)))
     (js-err (name (or (:error sig-or-err) :sign-failed)))
     (clj->js (merge {"ok" true
                      "pubkey" (kp/public-key provider)
                      "keystore_security_tier" (name (kp/security-tier provider))
                      "signature_hex" (fressian/bytes->hex sig-or-err)}
                     extra)))))

(defn build-light-node-api
  "Constructs the unified `BitechoLightNode` browser console CLI & v1.1.0 Headless API object
   exposing EVERY Node/JVM CLI verb from `browser-cli/browser-cli-verb-inventory` as a camelCase
   Promise-returning method, plus the additive D40.4 v1.0.0 contract (`apiVersion`, `getStatus`,
   `onEvent`, `listPetnames`, `setPetname`, `listSessions`, `listSubnets`, `sendMessage`,
   `sendBroadcast`, `getArtifact`), BIP-017a v1.1.0 additive facade (`openChannel`, `openSession`,
   `acceptOffer`, `approveOffer`, `denyOffer`, `listPendingOffers`, `registerYubiKey`,
   `recoverYubiKey`, `saveIdentity`, `getChunkedArtifact`), `exec`, `cli`, `help`, `verbs`,
   `peers`, `reconnect`, and `autoUpdaterStatus`."
  []
  (let [obj #js {"apiVersion" browser-cli/api-version
                 "exec" exec-light-node-verb
                 "cli" exec-light-node-cli
                 "verbs" (fn [] (p-js browser-cli/browser-cli-verb-inventory))
                 "peers" (fn [] (get-peers-status @active-node-atom))
                 "reconnect" (fn [& [opts]] (reconnect-browser-node! opts))
                 "disconnect" (fn [] (js/Promise.resolve (disconnect-mesh @active-node-atom)))
                 "autoUpdaterStatus" (fn [] (p-js (or (:updater @browser-runtime-atom) {:status "not-started"})))
                 "initNode" init-node
                 "stopNode" stop-node
                 "getState" get-state
                 "getStatus" get-light-node-status
                 "onEvent" on-event
                 "listPetnames" list-petnames-v1
                 "setPetname" set-petname-v1
                 "listSessions" list-sessions-v1
                 "listSubnets" list-subnets-v1
                 "subscribeSubnets" subscribe-subnets-v1
                 "sendMessage" send-message-v1
                 "sendBroadcast" send-broadcast-v1
                 "getArtifact" get-artifact-v1
                 "version" config/version}]
    ;; Attach every recognized CLI verb as a Closure :advanced-safe camelCase JS method
    (doseq [[verb {:keys [js-method]}] browser-cli/browser-cli-verb-inventory]
      (gobj/set obj js-method
                (fn [& [params opts]]
                  (exec-light-node-verb verb params opts))))
    ;; Attach additive BIP-017a v1.1.0 + backup + PQC top-level camelCase facade methods
    (let [with-node! (fn [f] (if-let [na @active-node-atom] (f na) (node-not-initialized-promise)))]
      (doseq [[k v] {"subscribeSubnets" subscribe-subnets-v1
                     "openChannel" open-channel-v11
                     "openSession" open-session-v11
                     "acceptOffer" accept-offer-v11
                     "approveOffer" approve-offer-v11
                     "denyOffer" deny-offer-v11
                     "listPendingOffers" list-pending-offers-v11
                     "registerYubiKey" register-yubikey-v11
                     "recoverYubiKey" recover-yubikey-v11
                     "recoverFromWebCrypto" recover-from-webcrypto
                     "rotatePrincipal" rotate-principal!
                     "saveIdentity" save-identity-v11
                     "getChunkedArtifact" get-chunked-artifact-v11
                     "queryStatusz" query-statusz!
                     "backupPut" browser-backup-put-v1
                     "backupRestore" browser-backup-restore-v1
                     "backupStatus" browser-backup-status-v1
                     "provisionKemKeys" provision-kem-keys!
                     "rotateKemKeys" rotate-kem-keys!
                     "keyProviderStatus"
                     (fn []
                       (with-node!
                         (fn [na]
                           (let [provider (active-browser-key-provider @na)
                                 tier (kp/security-tier provider)]
                             (p-js {"ok" true
                                    "pubkey" (kp/public-key provider)
                                    "keystore_security_tier" (name tier)
                                    "non_extractable" (boolean (contains? #{:webcrypto-non-extractable :webauthn-prf-non-extractable} tier))
                                    "webcrypto_available" (browser-webcrypto-available?)
                                    "webauthn_available" (browser-webauthn-available?)
                                    "async_sign_supported" (boolean (satisfies? kp/IAsyncKeyProvider provider))})))))
                     "initWebCryptoKeyProvider"
                     (fn []
                       (with-node!
                         (fn [na]
                           (-> (create-browser-webcrypto-key-provider! na)
                               (.then (fn [res]
                                        (clj->js {"ok" (boolean (:ok? res))
                                                  "pubkey" (:pubkey res)
                                                  "keystore_security_tier" (name (or (:tier res) :ephemeral-memory))
                                                  "persisted_idb" (boolean (:persisted-idb? res))
                                                  "error" (when (:error res) (name (:error res)))})))))))
                     "signAsync"
                     (fn [msg]
                       (with-node!
                         (fn [na]
                           (let [provider (active-browser-key-provider @na)
                                 msg-u8 (cond
                                          (instance? js/Uint8Array msg) msg
                                          (string? msg) (fressian/utf8->bytes msg)
                                          :else (fressian/utf8->bytes (str (or msg ""))))]
                             (-> (kp/sign-async provider msg-u8)
                                 (.then #(format-sign-async-result-js provider %)))))))
                     "signQuorumPointer"
                     (fn [req]
                       (with-node!
                         (fn [na]
                           (let [m (opts-obj->clj req)
                                 subnet (str (or (browser/kget m :subnet :subnet-id) ""))
                                 path (str (or (:path m) ""))
                                 seq-num (long (or (:seq m) 0))
                                 target-cid (browser/kget m :targetCid :target-cid :target_cid)
                                 provider (active-browser-key-provider @na)
                                 msg-u8 (wave-c/build-quorum-signing-bytes subnet path seq-num target-cid)]
                             (if (or (str/blank? subnet) (str/blank? path) (not (pos? seq-num)))
                               (js/Promise.resolve (js-err "invalid-quorum-pointer-params"))
                               (-> (kp/sign-async provider msg-u8)
                                   (.then #(format-sign-async-result-js
                                            provider %
                                            {"subnet" subnet "path" path "seq" seq-num
                                             "target_cid" (or target-cid "tombstone")
                                             "signing_bytes_hex" (fressian/bytes->hex msg-u8)}))))))))}]
        (gobj/set obj k v)))
    obj))

(def light-node-api
  "Global BitechoLightNode console CLI parity API object (Rule 6)."
  (build-light-node-api))

(defn build-browser-mcp-adapter
  "Builds Browser MCP JSON-RPC 2.0 adapter delegating to `mcp/handle-jsonrpc-request-async`
   and routing `tools/call` through `exec-light-node-verb` (fail-closed on unsupported verbs).
   Attaches `.tools`, `.request`, and `.requestJson` onto `base-fn` so `BitechoLightNode.mcp`
   preserves callable CLI verb `fn?` parity alongside MCP JSON-RPC dispatch."
  ([] (build-browser-mcp-adapter exec-light-node-verb nil))
  ([exec-verb-fn] (build-browser-mcp-adapter exec-verb-fn nil))
  ([exec-verb-fn base-fn]
   (let [parse-req (fn [req-or-json]
                     (cond
                       (string? req-or-json)
                       (let [trimmed (str/trim req-or-json)]
                         (if (str/blank? trimmed)
                           ::blank
                           (try
                             (let [v (js->clj (.parse js/JSON trimmed) :keywordize-keys false)]
                               (if (map? v) v ::parse-error))
                             (catch :default _ ::parse-error))))

                       (map? req-or-json)
                       req-or-json

                       (some? req-or-json)
                       (let [v (js->clj req-or-json :keywordize-keys false)]
                         (if (map? v) v ::parse-error))

                       :else ::parse-error))
         stringify (fn [m] (.stringify js/JSON (clj->js m)))
         exec-cmd-async! (fn [cmd-map on-done]
                           (try
                             (let [p (exec-verb-fn (get cmd-map "cmd") cmd-map nil)]
                               (.then p
                                      (fn [resp]
                                        (on-done (if (map? resp) resp (js->clj resp :keywordize-keys false))))
                                      (fn [err]
                                        (on-done {"ok" false
                                                  "error" (str (or (when err (.-message err)) err "browser-mcp-exec-failed"))}))))
                             (catch :default e
                               (on-done {"ok" false "error" (str (or (.-message e) e "browser-mcp-exec-failed"))}))))
         dispatch-clj (fn [req-or-json as-json?]
                        (js/Promise.
                         (fn [resolve _reject]
                           (let [parsed (parse-req req-or-json)]
                             (cond
                               (= parsed ::blank)
                               (resolve nil)

                               (= parsed ::parse-error)
                               (let [err-resp {"jsonrpc" "2.0"
                                               "id" nil
                                               "error" {"code" -32700 "message" "Parse error"}}]
                                 (resolve (if as-json? (stringify err-resp) (clj->js err-resp))))

                               :else
                               (mcp/handle-jsonrpc-request-async
                                parsed exec-cmd-async! stringify
                                (fn [rpc-resp]
                                  (resolve (when rpc-resp
                                             (if as-json? (stringify rpc-resp) (clj->js rpc-resp)))))))))))
         target (or base-fn
                    (fn [& args]
                      (let [p (first args)
                            opts (second args)]
                        (exec-verb-fn "mcp" p opts))))]
     (gobj/set target "tools" (fn [] (p-js mcp/curated-mcp-tools)))
     (gobj/set target "request" (fn [req-or-json] (dispatch-clj req-or-json false)))
     (gobj/set target "requestJson" (fn [req-or-json] (dispatch-clj req-or-json true)))
     target)))

(def light-node-mcp-api
  "Browser MCP JSON-RPC 2.0 adapter instance shared by BitechoLightNode.mcp and BitechoBrowser.mcp."
  (build-browser-mcp-adapter exec-light-node-verb (gobj/get light-node-api "mcp")))

(defn build-browser-mcp-app-bridge
  "Builds Browser narrow capability-gated MCP App Bridge for sandboxed iframes (`postMessage`)
   and same-origin tabs (`BroadcastChannel(\"bitecho-mcp-v1\")`). Defaults to strict `:read-only`
   policy; mutating tools require explicit `mutationPolicy: \"allow-with-confirm\"` + `confirmFn`;
   private keys/keystores/passphrases are never exposed and recursively redacted."
  ([] (build-browser-mcp-app-bridge light-node-mcp-api))
  ([mcp-adapter]
   (let [opts->clj #(or (js-opts->map %) {})
         opt-get (fn [opts k jk] (when opts (or (get opts k) (gobj/get opts jk))))
         err-js #(clj->js {"ok" false "error" (if (keyword? %) (name %) (str %))})
         parse-json-fn #(js->clj (.parse js/JSON %) :keywordize-keys false)
         write-json-fn #(.stringify js/JSON (clj->js %))
         mounted-out (fn [mounted extra]
                       (clj->js (merge extra {"ok" true
                                              "unmount" (gobj/get mounted "unmount")
                                              "stats" (gobj/get mounted "stats")
                                              "diagnostics" (gobj/get mounted "diagnostics")})))
         reply-rpc-error! (fn [reply! req-id code msg]
                            (reply! (mcp-bridge/wrap-bridge-envelope
                                     (mcp-bridge/jsonrpc-error-response req-id code msg))))
         deny-rpc! (fn [stats-atom reply! req-id code msg]
                     (swap! stats-atom update :denied inc0)
                     (reply-rpc-error! reply! req-id code msg))
         resolve-or-create-iframe!
         (fn [container-or-iframe]
           (if (= "IFRAME" (str/upper-case (str (or (gobj/get container-or-iframe "tagName") ""))))
             container-or-iframe
             (let [el (.createElement js/document "iframe")]
               (.appendChild container-or-iframe el)
               el)))
         parse-policy #(browser/parse-mcp-bridge-policy (opts->clj %))
         current-self-origin #(or (opt-get % :selfOrigin "selfOrigin") (browser-self-origin))
         record-diags! #(swap! %1 mcp-bridge/record-bridge-decision-stats %2)
         reply-rpc-result!
         (fn [reply! resp-js]
           (reply! (mcp-bridge/wrap-bridge-envelope
                    (mcp-bridge/sanitize-mcp-bridge-payload
                     (js->clj resp-js :keywordize-keys false) parse-json-fn write-json-fn))))
         execute-decision!
         (fn [stats-atom decision confirm-fn reply!]
           (let [plan (mcp-bridge/plan-bridge-decision-action decision (fn? confirm-fn) parse-json-fn write-json-fn)]
             (case (:plan plan)
               :ignore nil
               :reply (reply! (:envelope plan))
               :deny (deny-rpc! stats-atom reply! (:req-id plan) (:code plan) (:message plan))
               :execute-rpc
               (-> (.request mcp-adapter (clj->js (:rpc-req plan)))
                   (.then #(reply-rpc-result! reply! %))
                   (.catch #(reply-rpc-error! reply! (:req-id plan) -32603 (or (err-msg %) "bridge-exec-failed"))))
               :confirm-and-execute
               (-> (js/Promise.resolve (confirm-fn (clj->js (:confirm-payload plan))))
                   (.then (fn [approved?]
                            (if-not (boolean approved?)
                              (deny-rpc! stats-atom reply! (:req-id plan) -32002 "User denied mutating MCP tool execution")
                              (-> (.request mcp-adapter (clj->js (:rpc-req plan)))
                                  (.then #(reply-rpc-result! reply! %))))))
                   (.catch #(deny-rpc! stats-atom reply! (:req-id plan) -32002 (or (err-msg %) "confirmation-error")))))))
         mount-iframe!
         (fn [iframe-el & [opts]]
           (let [pol (parse-policy opts)
                 self-origin (current-self-origin opts)
                 win-target (or (opt-get opts :window "window") (when (exists? js/window) js/window))
                 iframe-win (when iframe-el (gobj/get iframe-el "contentWindow"))
                 sandbox-attr (when (and iframe-el (fn? (gobj/get iframe-el "getAttribute")))
                                (.getAttribute iframe-el "sandbox"))
                 sb-check (mcp-bridge/validate-sandbox-flags sandbox-attr pol)
                 confirm-fn (opt-get opts :confirmFn "confirmFn")
                 stats-atom (server-shared/init-atom-cursor! browser-runtime-atom [:mcp-bridge-stats :post-message]
                                                             {:requests 0 :allowed 0 :denied 0 :diagnostics []})]
             (cond
               (nil? iframe-win) (err-js :missing-iframe-content-window)
               (not (:ok? sb-check)) (err-js (:error sb-check))
               (nil? win-target) (err-js :missing-host-window)
               :else
               (let [on-msg
                     (fn [ev]
                       (when (= (gobj/get ev "source") iframe-win)
                         (let [src-origin (gobj/get ev "origin")
                               raw-data (gobj/get ev "data")
                               env-clj (when raw-data (js->clj raw-data :keywordize-keys false))
                               decision (mcp-bridge/evaluate-bridge-request
                                         {:transport :post-message :source-origin src-origin :self-origin self-origin
                                          :source-matched? true :envelope env-clj :policy pol
                                          :sandboxed-null-origin? (or (:allow-sandboxed-null-origin? pol) (= "null" src-origin))})
                               reply-origin (mcp-bridge/resolve-reply-target-origin src-origin self-origin)
                               reply! #(.postMessage iframe-win (clj->js %) reply-origin)]
                           (when (or (:ok? decision)
                                     (and (map? env-clj) (= mcp-bridge/mcp-bridge-channel (get env-clj "channel"))))
                             (record-diags! stats-atom decision)
                             (execute-decision! stats-atom decision confirm-fn reply!)))))]
                 (.addEventListener win-target "message" on-msg)
                 (clj->js {"ok" true
                           "unmount" #(.removeEventListener win-target "message" on-msg)
                           "stats" #(clj->js @stats-atom)
                           "diagnostics" #(clj->js (:diagnostics @stats-atom))})))))
         verify-attributed-app-in-host!
         (fn [app-origin app-cid]
           (let [norm-cid (when (string? app-cid) (str/lower-case (str/trim app-cid)))]
             (mcp-bridge/verify-attributed-app-pointer
              app-origin app-cid
              (get-in @browser-runtime-atom [:verified-app-pointers [app-origin norm-cid]])
              (when @active-node-atom (:light-state @@active-node-atom))
              browser/match-attributed-app-pointer
              data/verify-pointer)))
         prompt-app-grant-modal!
         (fn [{:keys [scope] :as modal-opts}]
           (if-not (and (exists? js/document) (.-body js/document))
             (js/Promise.resolve false)
             (js/Promise.
              (fn [resolve _]
                (let [spec (mcp-bridge/grant-modal-spec scope (browser/format-app-grant-modal-body modal-opts))
                      mk (fn [tag css text]
                           (let [el (.createElement js/document tag)]
                             (set! (.-cssText (.-style el)) css)
                             (when text (set! (.-textContent el) text))
                             el))
                      overlay (mk "div" (:overlay-css spec) nil)
                      card (mk "div" (:card-css spec) nil)
                      btn-row (mk "div" (:btn-row-css spec) nil)
                      deny-btn (mk "button" (:deny-css spec) "Deny")
                      allow-btn (mk "button" (:allow-css spec) (:allow-text spec))
                      finish! (fn [ok?]
                                (when (.-parentNode overlay) (.removeChild (.-parentNode overlay) overlay))
                                (resolve (boolean ok?)))]
                  (.addEventListener deny-btn "click" (fn [_] (finish! false)))
                  (.addEventListener allow-btn "click" (fn [_] (finish! true)))
                  (doseq [c [deny-btn allow-btn]] (.appendChild btn-row c))
                  (doseq [c [(mk "h3" (:title-css spec) (:title-text spec))
                             (mk "div" (:body-css spec) (:body-text spec))
                             btn-row]]
                    (.appendChild card c))
                  (.appendChild overlay card)
                  (.appendChild (.-body js/document) overlay))))))
         enqueue-app-grant-check!
         (fn [{:keys [app-origin cid scope] :as modal-opts}]
           (let [prev (or (:grant-modal-tail @browser-runtime-atom) (js/Promise.resolve nil))
                 next-p (.then prev
                               (fn [_]
                                 (if (:granted? (artifact-browser/check-app-grant (app-grants-state) app-origin cid scope (.now js/Date)))
                                   true
                                   (-> (prompt-app-grant-modal! modal-opts)
                                       (.then (fn [approved?]
                                                (let [[st' _] (artifact-browser/transition-app-grants
                                                               (app-grants-state)
                                                               {:type (if approved? :grant :deny) :app-origin app-origin
                                                                :cid cid :scope scope :now-ms (.now js/Date)})]
                                                  (swap! browser-runtime-atom assoc :app-grants st')
                                                  (boolean approved?))))))))]
             (swap! browser-runtime-atom assoc :grant-modal-tail (.catch next-p (fn [_] nil)))
             next-p))
         handle-attributed-app-bc!
         (fn [stats-atom env-clj reply!]
           (let [plan (mcp-bridge/plan-attributed-bc-request
                       {:env-clj env-clj
                        :verify-app-fn verify-attributed-app-in-host!
                        :allowed-paid-plugin-ops (:allowed-paid-plugin-ops @browser-runtime-atom)
                        :prepare-rpc-fn browser/prepare-attributed-app-rpc})
                 run-rpc! (fn [req-id eff-req]
                            (-> (.request mcp-adapter (clj->js eff-req))
                                (.then (fn [resp-js]
                                         (swap! stats-atom update :allowed inc0)
                                         (reply-rpc-result! reply! resp-js)))
                                (.catch #(reply-rpc-error! reply! req-id -32603 (or (err-msg %) "bridge-exec-failed")))))]
             (case (:plan plan)
               :ignore nil
               :deny (deny-rpc! stats-atom reply! (:req-id plan) (:code plan) (:message plan))
               :execute (run-rpc! (:req-id plan) (:eff-req plan))
               :prompt-and-execute
               (-> (enqueue-app-grant-check! (:modal-opts plan))
                   (.then (fn [approved?]
                            (if approved?
                              (run-rpc! (:req-id plan) (:eff-req plan))
                              (deny-rpc! stats-atom reply! (:req-id plan) -32002
                                         (str "User denied artifact app " (name (:scope plan)) " grant")))))))))
         start-bc!
         (fn [& [opts]]
           (let [pol (parse-policy opts)
                 self-origin (current-self-origin opts)
                 bc-factory (or (opt-get opts :broadcastChannelFactory "broadcastChannelFactory")
                                (when (exists? js/BroadcastChannel) #(js/BroadcastChannel. %)))
                 confirm-fn (opt-get opts :confirmFn "confirmFn")
                 ignore-active? (boolean (opt-get opts :ignoreActiveNodeCheck "ignoreActiveNodeCheck"))
                 stats-atom (server-shared/init-atom-cursor! browser-runtime-atom [:mcp-bridge-stats :broadcast-channel]
                                                             {:requests 0 :allowed 0 :denied 0 :diagnostics []})]
             (if-not (fn? bc-factory)
               (js-err "broadcast-channel-unavailable")
               (let [bc (bc-factory mcp-bridge/mcp-bridge-channel)
                     make-bc-reply! (fn [ch cid]
                                      (fn [msg-map]
                                        (let [scoped-js (clj->js (mcp-bridge/build-bc-scoped-reply msg-map ch cid))]
                                          (if ch
                                            (let [rbc (bc-factory ch)]
                                              (try (.postMessage rbc scoped-js)
                                                   (finally
                                                     (when-let [close-fn (gobj/get rbc "close")]
                                                       (.call close-fn rbc)))))
                                            (.postMessage bc scoped-js)))))
                     on-bc-msg (fn [ev]
                                 (when (or ignore-active? (some? @active-node-atom))
                                   (let [raw-data (gobj/get ev "data")
                                         src-origin (or (gobj/get ev "origin") self-origin)
                                         env-clj (when raw-data (js->clj raw-data :keywordize-keys false))]
                                     (if (mcp-bridge/attributed-bc-envelope? env-clj src-origin self-origin)
                                       (let [reply! (make-bc-reply! (get env-clj "reply_channel") (get env-clj "client_id"))]
                                         (swap! stats-atom update :requests inc0)
                                         (handle-attributed-app-bc! stats-atom env-clj reply!))
                                       (let [decision (mcp-bridge/evaluate-bridge-request
                                                       {:transport :broadcast-channel :source-origin src-origin
                                                        :self-origin self-origin :source-matched? true
                                                        :envelope env-clj :policy pol})
                                             reply! (make-bc-reply! (:reply-channel decision) (:client-id decision))]
                                         (when-not (contains? #{:ignore-notification :ignore-response} (:action decision))
                                           (record-diags! stats-atom decision))
                                         (execute-decision! stats-atom decision confirm-fn reply!))))))]
                 (gobj/set bc "onmessage" on-bc-msg)
                 (clj->js {"ok" true
                           "channel" mcp-bridge/mcp-bridge-channel
                           "close" #(.close bc)
                           "stats" #(clj->js @stats-atom)
                           "diagnostics" #(clj->js (:diagnostics @stats-atom))})))))
         launch-app!
         (fn [container-or-iframe opts]
           (let [m (opts->clj opts)
                 self-origin (current-self-origin opts)
                 pol (parse-policy opts)
                 url-chk (mcp-bridge/validate-app-url (str (or (:url m) ""))
                                                      {:self-origin self-origin :allowed-origins (:allowed-origins pol)})
                 sandbox-str (str (or (:sandbox m) "allow-scripts"))
                 sb-chk (mcp-bridge/validate-sandbox-flags sandbox-str pol)]
             (cond
               (not (:ok? url-chk)) (err-js (:error url-chk))
               (not (:ok? sb-chk)) (err-js (:error sb-chk))
               (nil? container-or-iframe) (err-js :missing-app-container)
               :else
               (let [iframe (resolve-or-create-iframe! container-or-iframe)]
                 (.setAttribute iframe "sandbox" sandbox-str)
                 (let [mounted (mount-iframe! iframe opts)]
                   (if-not (boolean (gobj/get mounted "ok"))
                     mounted
                     (do
                       (.setAttribute iframe "src" (:url url-chk))
                       (mounted-out mounted {"url" (:url url-chk) "sandbox" sandbox-str "iframe" iframe}))))))))
         launch-artifact-app!
         (fn [container-or-iframe opts]
           (let [m (opts->clj opts)
                 html-str (str (or (:html m) ""))
                 computed-cid (when-not (str/blank? html-str)
                                (crypto/sha256-hex (.encode (js/TextEncoder.) html-str)))
                 launch-chk (mcp-bridge/validate-artifact-app-launch {:opts m :computed-cid computed-cid})]
             (cond
               (not (:ok? launch-chk)) (err-js (:error launch-chk))
               (nil? container-or-iframe) (err-js :missing-app-container)
               (not (and (exists? js/crypto) (.-getRandomValues js/crypto))) (err-js :csprng-unavailable)
               :else
               (let [nonce-bytes (js/Uint8Array. 16)
                     _ (.getRandomValues js/crypto nonce-bytes)
                     mount-nonce (apply str (map #(-> (.toString % 16) (.padStart 2 "0")) (array-seq nonce-bytes)))
                     iframe (resolve-or-create-iframe! container-or-iframe)
                     _ (.setAttribute iframe "sandbox" "allow-scripts")
                     _ (.setAttribute iframe "referrerpolicy" "no-referrer")
                     {:keys [mount-opts init-message result-extras]}
                     (mcp-bridge/build-artifact-app-mount-spec m (:art-chk launch-chk) mount-nonce)
                     mounted (mount-iframe! iframe mount-opts)]
                 (if-not (boolean (gobj/get mounted "ok"))
                   mounted
                   (do
                     (.addEventListener iframe "load"
                                        (fn []
                                          (when-let [cw (gobj/get iframe "contentWindow")]
                                            (.postMessage cw (clj->js init-message) "*"))))
                     (.setAttribute iframe "srcdoc" (:wrapped-html launch-chk))
                     (mounted-out mounted (assoc result-extras "iframe" iframe))))))))]
     #js {"channel" mcp-bridge/mcp-bridge-channel
          "mountIframe" mount-iframe!
          "startBroadcastChannel" start-bc!
          "launchApp" launch-app!
          "launchArtifactApp" launch-artifact-app!
          "validateAppUrl" (fn [u & [opts]]
                             (let [pol (parse-policy opts)
                                   r (mcp-bridge/validate-app-url u {:self-origin (current-self-origin opts)
                                                                     :allowed-origins (:allowed-origins pol)})]
                               (clj->js {"ok" (boolean (:ok? r))
                                         "url" (:url r)
                                         "error" (when (:error r) (name (:error r)))})))
          "allowedTools" (fn [& [opts]]
                           (clj->js (mcp-bridge/filter-manifest-tools (parse-policy opts))))})))

(def browser-mcp-bridge-api
  "Browser MCP App Bridge instance shared by BitechoLightNode.mcpBridge and BitechoBrowser.mcpBridge."
  (build-browser-mcp-app-bridge light-node-mcp-api))

(defn ensure-default-broadcast-channel-bridge!
  "Starts singleton read-only `BroadcastChannel(\"bitecho-mcp-v1\")` bridge when running in a Browser context."
  []
  (when (and (exists? js/BroadcastChannel) (nil? (:broadcast-channel-bridge @browser-runtime-atom)))
    (let [ctrl ((gobj/get browser-mcp-bridge-api "startBroadcastChannel") #js {"mutationPolicy" "deny"})]
      (when (boolean (gobj/get ctrl "ok"))
        (swap! browser-runtime-atom assoc :broadcast-channel-bridge ctrl)
        ctrl))))

(let [sci-loaded (fn [] (puzzle-ops/sci-loaded?))]
  (doseq [[k v] {"mcp" light-node-mcp-api
                 "mcpBridge" browser-mcp-bridge-api
                 "isSciLoaded" sci-loaded
                 "loadSciRuntime" ensure-sci-loaded!}]
    (gobj/set light-node-api k v)
    (gobj/set api k v)))
(gobj/set api "lightNode" light-node-api)
(doseq [k ["exec" "cli" "verbs" "peers" "reconnect"
           "backupPut" "backupRestore" "backupStatus"
           "provisionKemKeys" "rotateKemKeys"
           "keyProviderStatus" "initWebCryptoKeyProvider"
           "signAsync" "signQuorumPointer"]]
  (gobj/set api k (gobj/get light-node-api k)))
(doseq [[k v]
        {"appGrants"
         (fn []
           (let [st (app-grants-state)]
             (clj->js {"grants" (vec (vals (:grants st))) "counters" (:counters st)})))
         "revokeAppGrants"
         (fn [& [app-origin cid]]
           (let [cur-st (app-grants-state)
                 ev (if (ln-shared/non-blank-str? app-origin)
                      {:type :revoke :app-origin app-origin :cid cid}
                      {:type :revoke-all})
                 [st' effs] (artifact-browser/transition-app-grants cur-st ev)]
             (swap! browser-runtime-atom assoc :app-grants st')
             (clj->js {"ok" true "effects" effs "remaining" (count (:grants st'))})))
         "selectBrowserTransports"
         (fn [peer-pk]
           (let [na @active-node-atom
                 {:keys [transports effects]} (disco/select-transports (when na (get-in @na [:conn :disco])) (str peer-pk) :browser)]
             (clj->js {:transports transports :diagnostics effects})))
         "planBrowserDialTargets"
         (fn [peer-pk & [fallback-cands]]
           (let [na @active-node-atom
                 {:keys [targets discovered-count effects]}
                 (disco/plan-dial-targets (when na (get-in @na [:conn :disco])) (str peer-pk) :browser (if fallback-cands (js->clj fallback-cands) []))]
             (clj->js {:targets targets :discoveredCount discovered-count :diagnostics effects})))}]
  (gobj/set api k v))

(when (exists? js/goog)
  (.exportSymbol js/goog "BitechoBrowser" api)
  (.exportSymbol js/goog "BitechoLightNode" light-node-api))
(when (exists? js/globalThis)
  (gobj/set js/globalThis "BitechoBrowser" api)
  (gobj/set js/globalThis "BitechoLightNode" light-node-api))
(when (exists? js/window)
  (gobj/set js/window "BitechoBrowser" api)
  (gobj/set js/window "BitechoLightNode" light-node-api))

;; Wire default BroadcastChannel bridge & document visibilitychange listener
(when (and (exists? js/window) (exists? js/BroadcastChannel))
  (ensure-default-broadcast-channel-bridge!))

(when (and (exists? js/document) (some? (.-addEventListener js/document)))
  (.addEventListener js/document "visibilitychange"
                     (fn [_]
                       (when-let [na @active-node-atom]
                         (let [state (if (= (.-visibilityState js/document) "hidden") "hidden" "visible")]
                           (handle-visibility-change! na state))))))
