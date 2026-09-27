(in-package #:cl-ssl)

;;; TLS protocol implementation

(defconstant +tls-max-record-size+ 16384)

(defun tls-handshake (ctx stream &optional (role :server))
  "Perform TLS handshake. Returns context on success, signals error on failure."
  (setf (tls-context-stream ctx) stream)
  (setf (tls-context-handshake-state ctx)
        (cl-ssl.handshake::init-handshake-state))
  ;; Role marker used by both TLS 1.2 and TLS 1.3 key assignment
  (setf (cl-ssl.handshake::handshake-state-tls13-is-server
         (tls-context-handshake-state ctx))
        (eq role :server))
  (case role
    (:server (tls-server-handshake ctx stream))
    (:client (tls-client-handshake ctx stream))))

(defun send-handshake-record (stream hs-state data &key (content-type 22) (version #x0303))
  "Send handshake data, appending to accumulator first."
  (cl-ssl.handshake:append-handshake-message hs-state data)
  (send-record stream data :content-type content-type :version version))

;;; Shared helpers

(defun derive-keys (hs-state cipher-suite pre-master-secret ctx &optional (version #x0303))
  "Compute master secret and derive cipher states.
CTX may be NIL for transcript-only derivation. States are assigned per role:
the client writes with client_write keys; the server with server_write keys."
  (let* ((mac-hash (cl-ssl.crypto:cipher-suite-mac-hash-type cipher-suite))
         (master-secret (cl-ssl.crypto:compute-master-secret
                         pre-master-secret
                         (cl-ssl.handshake::handshake-state-client-random hs-state)
                         (cl-ssl.handshake::handshake-state-server-random hs-state)
                         version
                         (cl-ssl.crypto:cipher-suite-prf-hash cipher-suite))))
    (setf (cl-ssl.handshake::handshake-state-master-secret hs-state) master-secret)
    (when ctx
      (multiple-value-bind (client-state server-state)
          (cl-ssl.crypto:derive-cipher-states
           cipher-suite master-secret
           (cl-ssl.handshake::handshake-state-client-random hs-state)
           (cl-ssl.handshake::handshake-state-server-random hs-state)
           version)
        ;; Server perspective: write with server keys, read with client keys
        (if (cl-ssl.handshake::handshake-state-tls13-is-server hs-state)
            (setf (tls-context-write-state ctx) server-state
                  (tls-context-read-state ctx) client-state)
            (setf (tls-context-write-state ctx) client-state
                  (tls-context-read-state ctx) server-state)))))
  (cl-ssl.handshake::handshake-state-master-secret hs-state))

(defun verify-finished-message (stream hs-state ctx master-secret label &optional (version #x0303))
  "Read Finished record, decrypt if needed, verify against expected verify data.
Expected data covers the transcript NOT including this Finished; after a
successful check the Finished is appended so the responder's own Finished
(whose transcript includes the peer's) is computed correctly."
  (let ((record (cl-ssl.record::decode-record stream)))
    (unless record (error "Failed to read Finished"))
    (let* ((raw-payload (cl-ssl.record::tls-record-payload record))
           ;; After the peer's ChangeCipherSpec the Finished arrives encrypted
           (payload (if (tls-context-read-state ctx)
                        (or (cl-ssl.crypto:record-decrypt
                             (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                             (tls-context-read-state ctx)
                             cl-ssl.record::+content-handshake+
                             raw-payload
                             version)
                            (progn
                              (format t "[DEC] suite=#x~4,'0X seq=~A key=~A mac=~A iv=~A~%"
                                      (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                                      (cl-ssl.handshake:cipher-state-sequence-number
                                       (tls-context-read-state ctx))
                                      (ironclad:byte-array-to-hex-string
                                       (cl-ssl.handshake:cipher-state-encryption-key
                                        (tls-context-read-state ctx)))
                                      (ironclad:byte-array-to-hex-string
                                       (cl-ssl.handshake:cipher-state-mac-key
                                        (tls-context-read-state ctx)))
                                      (ironclad:byte-array-to-hex-string
                                       (cl-ssl.handshake:cipher-state-iv
                                        (tls-context-read-state ctx))))
                              (error "Failed to decrypt ~A" label)))
                        raw-payload))
           (body (subseq payload 4))
           (prf-hash (cl-ssl.crypto:cipher-suite-prf-hash
                      (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
           (expected (cl-ssl.crypto:compute-verify-data
                      master-secret label
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state)
                      version
                      prf-hash)))
      (unless (equalp body expected)
        (error "~A verification failed" label))
      ;; Include peer's Finished in transcript for our own Finished computation
      (cl-ssl.handshake:append-handshake-message hs-state payload))))

;;; Server helpers

(defun build-ecdh-params (public-key-bytes)
  "Build ECDH parameters: curve_type(1) + named_curve(2) + key_len(1) + key."
  (let* ((len (+ 1 2 1 (length public-key-bytes)))
         (params (make-array len :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref params pos) #x03) (incf pos)       ; curve_type: named_curve
    (setf (aref params pos) #x00) (incf pos)       ; named_curve high byte
    (setf (aref params pos) #x17) (incf pos)       ; named_curve: secp256r1
    (setf (aref params pos) (length public-key-bytes)) (incf pos)
    (replace params public-key-bytes :start1 pos)
    params))

(defun send-ske-ecdhe (stream hs-state ctx)
  "Generate ECDH key pair, build params, sign with the certificate key, send SKE."
  (let ((private-key-plist (or (tls-context-private-key-plist ctx)
                               (error "Server requires a private key for ECDHE"))))
    (multiple-value-bind (private-key-x public-key-bytes)
        (cl-ssl.crypto:ecdh-generate-key :secp256r1)
      (setf (cl-ssl.handshake::handshake-state-private-key hs-state) private-key-x)
      (let* ((ecdh-params (build-ecdh-params public-key-bytes))
             (ske-payload (cl-ssl.crypto:make-signed-server-key-exchange
                           private-key-plist
                           (cl-ssl.handshake::handshake-state-client-random hs-state)
                           (cl-ssl.handshake::handshake-state-server-random hs-state)
                           ecdh-params)))
        (send-handshake-record stream hs-state
                               (cl-ssl.handshake::encode-server-key-exchange ske-payload))))))

(defun read-client-key-exchange (stream hs-state)
  "Read ClientKeyExchange and return client public key bytes (ECDHE) or encrypted PMS (RSA).
For ECDHE: returns 65-byte uncompressed point. For RSA: returns encrypted PreMasterSecret.
Skips an empty Certificate message that some clients send unprompted."
  (let ((record (cl-ssl.record::decode-record stream))
        (payload nil))
    (loop
      do (setq payload (and record (cl-ssl.record::tls-record-payload record)))
         (cond
           ((null payload) (error "Expected ClientKeyExchange"))
           ((and (= (aref payload 0) cl-ssl.handshake::+handshake-certificate+)
                 (>= (length payload) 4)
                 ;; Empty certificate chain: 3-byte list length of zero
                 (and (= (aref payload 4) 0) (= (aref payload 5) 0) (= (aref payload 6) 0))
                 (= (length payload) 7))
            ;; Append to transcript and keep looking for CKE
            (cl-ssl.handshake:append-handshake-message hs-state payload)
            (setq record (cl-ssl.record::decode-record stream)))
           (t (return))))
    (unless (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-client-key-exchange+))
      (error "Expected ClientKeyExchange"))
    (cl-ssl.handshake:append-handshake-message hs-state payload)
    (subseq payload 4)))

(defun read-client-changespec-and-finished (stream hs-state ctx cipher-suite cke-payload &optional (version #x0303))
  "Read client ChangeCipherSpec and Finished, derive keys, verify.
For RSA: cke-payload is the raw ClientKeyExchange body.
For ECDHE: cke-payload is the ECDH public key bytes."
  (let ((ccs (cl-ssl.record::decode-record stream)))
    (unless ccs (error "Failed to read ChangeCipherSpec"))
    (unless (= (cl-ssl.record::tls-record-content-type ccs) cl-ssl.record::+content-change-cipher-spec+)
      (error "Expected ChangeCipherSpec")))
  (let ((pre-master-secret
          (cond
            ((rsa-cipher-suite-p cipher-suite)
             ;; RSA: cke-payload contains 2-byte length + encrypted PMS
             (let* ((enc-len (logior (ash (aref cke-payload 1) 8) (aref cke-payload 2)))
                    (encrypted-pms (subseq cke-payload 3 (+ 3 enc-len)))
                    (private-key (cl-ssl.handshake:handshake-state-private-key hs-state)))
               (cl-ssl.crypto:rsa-decrypt-pre-master-secret private-key encrypted-pms)))
            ((ecdhe-cipher-suite-p cipher-suite)
             ;; ECDHE: cke-payload is raw ECDH public key
             (let* ((pk-len (aref cke-payload 0))
                    (pub-key (subseq cke-payload 1 (+ 1 pk-len))))
               (cl-ssl.crypto:ecdh-agree
                (cl-ssl.handshake::handshake-state-private-key hs-state)
                pub-key :secp256r1)))
            (t (error "Unknown cipher suite type for key exchange")))))
    (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state) pre-master-secret)
    (let ((master-secret (derive-keys hs-state cipher-suite pre-master-secret ctx version)))
      (verify-finished-message stream hs-state ctx master-secret "client finished" version))))

(defun send-server-finished (stream hs-state ctx &optional (version #x0303))
  "Send server ChangeCipherSpec then encrypted Finished (RFC 5246 Section 7.4.9)."
  (send-record stream (cl-ssl.handshake::encode-change-cipher-spec)
               :content-type 20 :version version)
  (let* ((prf-hash (cl-ssl.crypto:cipher-suite-prf-hash
                    (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
         (verify-data (cl-ssl.crypto:compute-verify-data
                       (cl-ssl.handshake::handshake-state-master-secret hs-state)
                       "server finished"
                       (cl-ssl.handshake::handshake-state-handshake-messages hs-state)
                       version
                       prf-hash))
         (finished-msg (cl-ssl.handshake::encode-finished verify-data)))
    (append-handshake-and-send-encrypted stream hs-state ctx finished-msg version)))

;;; Client helpers

(defun process-server-certificate (stream hs-state ctx)
  "Read Certificate message, parse X.509, extract public key.
For RSA certs, stores plist (:n <int> :e <int>). For ECDSA, stores raw key bytes.
If hostname is set on handshake state, verifies certificate hostname.
If verify-mode is :peer, verifies certificate chain against CA store."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read Certificate"))
    (when (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-certificate+))
      (let* ((body (subseq payload 4))
             (chain-len (logior (ash (aref body 0) 16) (ash (aref body 1) 8) (aref body 2)))
             (cert-der (subseq body 3 (+ 3 chain-len))))
        (cl-ssl.handshake:append-handshake-message hs-state payload)
        ;; Parse all certificates in chain
        (let ((certs nil)
              (pos 0))
          (loop while (< pos (length cert-der))
                do (let* ((cert-len (logior (ash (aref cert-der pos) 16)
                                            (ash (aref cert-der (+ pos 1)) 8)
                                            (aref cert-der (+ pos 2))))
                          (single-cert (subseq cert-der (+ pos 3) (+ pos 3 cert-len))))
                     (incf pos 3)
                     (incf pos cert-len)
                     (let* ((der (handler-case (cl-ssl.x509:pem-decode single-cert)
                                   (error () single-cert)))
                            (parsed (cl-ssl.x509:parse-certificate der)))
                       (when parsed (push parsed certs)))))
          (setf certs (nreverse certs))
          (when certs
            (let ((leaf (first certs)))
              (setf (cl-ssl.handshake::handshake-state-server-certificate hs-state) leaf)
            (when (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)
              (setf (tls-context-peer-ocsp-response ctx)
                    (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)))
              ;; Verify hostname if set
              (when (cl-ssl.handshake:handshake-state-hostname hs-state)
                (unless (cl-ssl.x509:verify-hostname
                         leaf
                         (cl-ssl.handshake:handshake-state-hostname hs-state))
                  (error "Certificate hostname verification failed for ~A"
                         (cl-ssl.handshake:handshake-state-hostname hs-state))))
              ;; Verify chain if verify-mode is :peer
              (when (eq (tls-context-verify-mode ctx) :peer)
                (let ((ca-store (tls-context-ca-certificates ctx)))
                  (unless ca-store
                    (error "No CA certificates loaded for verification"))
                  (cl-ssl.x509:verify-certificate-chain
                   certs ca-store :verify-hostname nil
                   :hostname (cl-ssl.handshake::handshake-state-hostname hs-state))))
              ;; Extract public key from leaf
              (let* ((pub-info (cl-ssl.x509:x509-certificate-public-key leaf))
                     (key-bytes (if (listp pub-info) (getf pub-info :key-bytes) pub-info)))
                (setf (cl-ssl.handshake::handshake-state-server-key-pub hs-state)
                      (if (eq (cl-ssl.x509:public-key-type pub-info) :rsa)
                          (cl-ssl.x509:parse-rsa-public-key key-bytes)
                          key-bytes))))))))))

(defun curve-id-to-group (id)
  "Convert a TLS NamedCurve registry id to our group keyword."
  (case id
    (#x001d :x25519)
    (#x0018 :secp384r1)
    (#x0017 :secp256r1)
    (otherwise :secp256r1)))

(defun parse-ecdhe-ske (ske-body)
  "Parse ECDH params from ServerKeyExchange body.
Returns (values server-ecdh-public-key named-curve-id)."
  (let ((pos 0))
    (incf pos)   ; curve_type
    (let ((curve-id (logior (ash (aref ske-body pos) 8)
                            (aref ske-body (1+ pos)))))
      (incf pos 2)
      (let ((key-len (aref ske-body pos)))
        (incf pos)
        (let ((server-ecdh-pub (subseq ske-body pos (+ pos key-len))))
          (values server-ecdh-pub curve-id))))))

(defun process-server-key-exchange (stream hs-state)
  "Read ServerKeyExchange, parse ECDH params, verify signature."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read ServerKeyExchange"))
    (when (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-server-key-exchange+))
      (let ((ske-body (subseq payload 4)))
        (cl-ssl.handshake:append-handshake-message hs-state payload)
        (multiple-value-bind (srv-pub curve-id)
            (parse-ecdhe-ske ske-body)
          (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state) srv-pub
                (cl-ssl.handshake::handshake-state-server-curve hs-state) curve-id))
        (let ((server-pub-key (cl-ssl.handshake::handshake-state-server-key-pub hs-state)))
          (unless server-pub-key
            (error "No server public key available for SKE verification"))
          (unless (cl-ssl.crypto:verify-server-key-exchange-signature
                   server-pub-key
                   (cl-ssl.handshake::handshake-state-client-random hs-state)
                   (cl-ssl.handshake::handshake-state-server-random hs-state)
                   ske-body)
            (error "ServerKeyExchange signature verification failed")))))))

(defun read-server-changespec-and-finished (stream hs-state ctx master-secret &optional (version #x0303))
  "Read server ChangeCipherSpec and Finished, verify."
  (let ((ccs (cl-ssl.record::decode-record stream)))
    (unless ccs (error "Failed to read server ChangeCipherSpec")))
  (verify-finished-message stream hs-state ctx master-secret "server finished" version))

(defun send-client-key-exchange (stream hs-state public-key-bytes)
  "Send ClientKeyExchange message. encode-client-key-exchange adds the length prefix."
  (send-handshake-record stream hs-state
                         (cl-ssl.handshake::encode-client-key-exchange public-key-bytes)))

(defun send-client-key-exchange-rsa (stream hs-state encrypted-pms)
  "Send ClientKeyExchange for RSA key exchange."
  (send-handshake-record stream hs-state
                         (cl-ssl.handshake::encode-client-key-exchange-rsa encrypted-pms)))

(defun send-client-finished (stream hs-state ctx master-secret &optional (version #x0303))
  "Send client ChangeCipherSpec then encrypted Finished (RFC 5246 Section 7.4.9)."
  (send-record stream (cl-ssl.handshake::encode-change-cipher-spec)
               :content-type 20 :version version)
  (let* ((mac-hash (cl-ssl.crypto:cipher-suite-mac-hash-type
                    (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
         (verify-data (cl-ssl.crypto:compute-verify-data
                       master-secret "client finished"
                       (cl-ssl.handshake::handshake-state-handshake-messages hs-state)
                       version
                       (cl-ssl.crypto:cipher-suite-prf-hash
                        (cl-ssl.handshake::handshake-state-cipher-suite hs-state))))
         (finished-msg (cl-ssl.handshake::encode-finished verify-data)))
    (append-handshake-and-send-encrypted stream hs-state ctx finished-msg version)))

(defun append-handshake-and-send-encrypted (stream hs-state ctx message-bytes version)
  "Append MESSAGE-BYTES to the transcript and send as an encrypted handshake
record using the context write state (TLS 1.2 style: outer type stays 22)."
  (cl-ssl.handshake:append-handshake-message hs-state message-bytes)
  (let ((write-state (tls-context-write-state ctx)))
    (if write-state
        (let ((encrypted (cl-ssl.crypto:record-encrypt
                          (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                          write-state
                          cl-ssl.record::+content-handshake+
                          message-bytes
                          version)))
          (send-record stream encrypted
                       :content-type cl-ssl.record::+content-handshake+
                       :version version))
        ;; No keys yet (shouldn't happen post-CCS): send plaintext
        (send-record stream message-bytes
                     :content-type cl-ssl.record::+content-handshake+
                     :version version))))

;;; Server handshake

(defun select-tls-version (client-max-version server-protocols)
  "Select TLS version. Returns highest version supported by both, or NIL."
  (let ((server-versions (loop for p in server-protocols
                               collect (case p
                                        (:tls-1.0 #x0301)
                                        (:tls-1.1 #x0302)
                                        (:tls-1.2 #x0303)
                                        (:tls-1.3 #x0304)))))
    (loop for v in (sort server-versions #'>)
          when (<= v client-max-version)
            return v)))

(defun version-to-protocol (version)
  "Convert TLS version integer to keyword."
  (case version
    (#x0301 :tls-1.0)
    (#x0302 :tls-1.1)
    (#x0303 :tls-1.2)
    (#x0304 :tls-1.3)))

(defun %negotiate-tls-version (ctx client-version supported-versions)
  "Pick the highest mutually supported version.
Returns the negotiated version number or NIL."
  (if supported-versions
      (let ((server-versions
              (loop for p in (tls-context-protocols ctx)
                    for v = (case p
                              (:tls-1.0 #x0301)
                              (:tls-1.1 #x0302)
                              (:tls-1.2 #x0303)
                              (:tls-1.3 #x0304))
                    when v collect v)))
        (loop for v in (sort server-versions #'>)
              when (member v supported-versions)
                return v))
      (select-tls-version client-version
                          (remove :tls-1.3 (tls-context-protocols ctx)))))

(defun %select-cipher-suite (ctx negotiated offered-suites-bytes)
  "Select the first cipher suite from CTX's preferences that the client
also offered, filtered by negotiated version. Errors if none match."
  (let* ((offered (remove-if
                   (lambda (s)
                     (if (= negotiated #x0304)
                         (not (tls13-cipher-suite-p s))
                         (tls13-cipher-suite-p s)))
                   (parse-cipher-suites offered-suites-bytes)))
         (cipher-suite (dolist (s (tls-context-cipher-suites ctx))
                         (when (member s offered)
                           (return s)))))
    (unless cipher-suite (error "No common cipher suite"))
    cipher-suite))

(defun read-client-hello (stream hs-state ctx)
  "Read and process ClientHello. Returns cipher-suite and client-hello plist."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read ClientHello"))
    (unless (= (cl-ssl.record::tls-record-content-type record) cl-ssl.record::+content-handshake+)
      (error "Expected handshake record"))
    (unless (= (aref payload 0) cl-ssl.handshake::+handshake-client-hello+)
      (error "Expected ClientHello"))
    (let ((ch-payload (subseq payload 4)))
      ;; Transcript uses the FULL handshake message including 4-byte header
      (cl-ssl.handshake:append-handshake-message hs-state payload)
      (let ((client-hello (cl-ssl.handshake::decode-client-hello ch-payload)))
        (setf (cl-ssl.handshake::handshake-state-client-random hs-state)
              (getf client-hello :client-random))
        ;; Track status_request so we can staple an OCSP response
        (let ((exts (getf client-hello :extensions)))
          (when exts
            (setf (cl-ssl.handshake::handshake-state-tls13-client-status-request
                   hs-state)
                  (and (getf exts :status-request) t))))
        ;; Negotiate version: prefer supported_versions extension (TLS 1.3+),
        ;; fall back to legacy_version field
        (let* ((client-version (getf client-hello :version))
               (supported-versions (getf client-hello :supported-versions))
               (negotiated-version
                 (%negotiate-tls-version ctx client-version supported-versions)))
          (unless negotiated-version
            (error "No common TLS version (client max: #x~4,'0X)" client-version))
          (setf (cl-ssl.handshake::handshake-state-version hs-state) negotiated-version)
          ;; Echo client's legacy_session_id (RFC 8446 requires it)
          (setf (cl-ssl.handshake::handshake-state-session-id hs-state)
                (getf client-hello :session-id))
          ;; TLS 1.3: store client key share for the highest-preference
          ;; group we have in common (x25519 preferred over secp256r1)
          (when (= negotiated-version #x0304)
            (let ((shares (or (getf client-hello :key-shares)
                              (list (getf client-hello :key-share)))))
              (let ((ks (loop for group in (list cl-ssl.handshake::+group-x25519+
                                                 cl-ssl.handshake::+group-secp256r1+)
                              when (assoc group shares :test #'=)
                                return it)))
                (unless ks
                  (error "No mutually supported key exchange group"))
                (setf (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)
                      (cdr ks))
                (setf (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
                      (car ks))))))
        ;; Select cipher suite, filtering by negotiated version
        ;; (TLS 1.3 suites are only valid for TLS 1.3 and vice versa)
        (let* ((negotiated (cl-ssl.handshake::handshake-state-version hs-state))
               (cipher-suite (%select-cipher-suite
                              ctx negotiated
                              (getf client-hello :cipher-suites))))
          (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state) cipher-suite)
          ;; TLS 1.3: hash type comes from the negotiated suite
          (when (= (cl-ssl.handshake::handshake-state-version hs-state) #x0304)
            (setf (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
                  (tls13-suite-hash-type cipher-suite))
            ;; PSK resumption offer: verify binder against session cache
            (let ((psk-offer (getf client-hello :pre-shared-key)))
              (when psk-offer
                (let* ((identities (getf psk-offer :identities))
                       (binders (getf psk-offer :binders))
                       (ticket (and identities (caar identities)))
                       (cache (tls-context-session-cache ctx))
                       (entry (and cache ticket
                                   (gethash (bytes->hex-string ticket) cache))))
                  (when (and entry binders (getf entry :psk))
                    ;; The binder was computed with the hash of the session
                    ;; being resumed, not of whatever suite this handshake just
                    ;; picked, so take the hash from the cached suite. Using the
                    ;; new one makes every resumption fail whenever the two
                    ;; hashes differ.
                    (let* ((cached-suite (getf entry :cipher-suite))
                           (hash-type
                             (if cached-suite
                                 (tls13-suite-hash-type cached-suite)
                                 (cl-ssl.handshake::handshake-state-tls13-hash-type
                                  hs-state)))
                           (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
                           (psk (getf entry :psk))
                           (early-secret
                            (cl-ssl.crypto:tls13-extract-secret
                             (make-array hash-len :element-type '(unsigned-byte 8)
                                         :initial-element 0)
                             psk hash-type))
                           (finished-key
                            (cl-ssl.crypto:tls13-compute-finished-key early-secret hash-type))
                           ;; The binder transcript is the partial ClientHello
                           ;; up to but not including the binders field
                           ;; (RFC 8446 section 4.2.11.2). PAYLOAD is the whole
                           ;; handshake message, header included, so what has
                           ;; to come off the end is the binders length, the
                           ;; binder length prefix and the binder value - three
                           ;; bytes and the binder. Dropping only the binder
                           ;; left those three in the hash, which is why no
                           ;; resumption offer was ever accepted.
                           (binder-len (length (first binders)))
                           (prefix (subseq payload 0 (- (length payload)
                                                        binder-len 3)))
                           (th (ecase hash-type
                                 (:sha256 (cl-ssl.crypto:sha256 prefix))
                                 (:sha384 (cl-ssl.crypto:sha384 prefix))))
                           (expected (ecase hash-type
                                       (:sha256 (cl-ssl.crypto:hmac-sha256 finished-key th))
                                       (:sha384 (cl-ssl.crypto:hmac-sha384 finished-key th)))))
                      (when (equalp expected (first binders))
                        ;; Accept resumption: remember PSK and force the
                        ;; original session's cipher suite
                        (setf (cl-ssl.handshake::handshake-state-tls13-psk hs-state) psk)
                        (let ((cached-suite (getf entry :cipher-suite)))
                          (when cached-suite
                            (setf cipher-suite cached-suite)
                            (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                                  cached-suite)
                            (setf (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
                                  (tls13-suite-hash-type cached-suite)))))))))))
          (let ((alpn (cl-ssl.handshake::negotiate-alpn
                       (getf client-hello :alpn)
                       (tls-context-alpn-protocols ctx))))
            (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state) alpn)
            (setf (tls-context-negotiated-alpn ctx) alpn))
          cipher-suite)))))

(defun send-server-hello-and-certificates (stream hs-state ctx cipher-suite)
  "Send ServerHello, Certificate, ServerKeyExchange (if ECDHE), ServerHelloDone."
  (let ((version (cl-ssl.handshake::handshake-state-version hs-state)))
    (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
          (cl-ssl.crypto:generate-random-bytes 32))
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-server-hello hs-state)
                           :version version)
    (when (tls-context-certificate ctx)
      (send-handshake-record stream hs-state
                             (cl-ssl.handshake::encode-certificate
                              (tls-context-certificate ctx))
                             :version version))
    (when (ecdhe-cipher-suite-p cipher-suite)
      (send-ske-ecdhe stream hs-state ctx))
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-server-hello-done)
                           :version version)))

(defun tls-server-handshake (ctx stream)
  "Perform server-side TLS handshake."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (let ((cipher-suite (read-client-hello stream hs-state ctx))
          (version (cl-ssl.handshake::handshake-state-version
                    (tls-context-handshake-state ctx))))
      ;; TLS 1.3 has a completely different flow
      (if (= version #x0304)
          (progn
            (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                  cipher-suite)
            (tls13-server-handshake ctx stream))
          (progn
            (send-server-hello-and-certificates stream hs-state ctx cipher-suite)
            ;; For RSA, set the private key on handshake state
            (when (and (rsa-cipher-suite-p cipher-suite) (tls-context-private-key ctx))
              (setf (cl-ssl.handshake::handshake-state-private-key hs-state)
                    (tls-context-private-key ctx)))
            (let ((cke-payload (read-client-key-exchange stream hs-state)))
              (read-client-changespec-and-finished
               stream hs-state ctx cipher-suite cke-payload version))
            (send-server-finished stream hs-state ctx version))))
    ctx))

;;; Client handshake

(defun read-server-hello-for-client (stream hs-state ctx)
  "Read ServerHello, store cipher suite, server random, ALPN, negotiated version.
Skips compatibility ChangeCipherSpec records (sent by OpenSSL around HRR)."
  (let* ((record (loop for r = (cl-ssl.record::decode-record stream)
                       unless r do (error "Failed to read ServerHello")
                       when (/= (cl-ssl.record::tls-record-content-type r)
                                cl-ssl.record::+content-change-cipher-spec+)
                         return r))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless (= (aref payload 0) cl-ssl.handshake::+handshake-server-hello+)
      (error "Expected ServerHello"))
      (let ((sh-payload (subseq payload 4))
            (version-pos 4))
        ;; Extract negotiated version from ServerHello (first 2 bytes of payload)
        (let ((server-version (logior (ash (aref sh-payload 0) 8)
                                      (aref sh-payload 1))))
          (setf (cl-ssl.handshake::handshake-state-version hs-state) server-version))
        (let ((sh-data (cl-ssl.handshake::decode-server-hello sh-payload)))
          ;; Transcript uses the FULL handshake message including header
          (cl-ssl.handshake:append-handshake-message hs-state payload)
          (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                (getf sh-data :cipher-suite))
          (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
                (getf sh-data :server-random))
          ;; TLS 1.3: negotiated version comes from supported_versions extension
          (when (getf sh-data :supported-version)
            (setf (cl-ssl.handshake::handshake-state-version hs-state)
                  (getf sh-data :supported-version)))
          ;; TLS 1.3: if we offered a PSK but the SH lacks pre_shared_key,
          ;; the server rejected resumption -- fall back to full handshake
          (when (and (cl-ssl.handshake::handshake-state-tls13-psk hs-state)
                     (not (getf sh-data :pre-shared-key-selected)))
            (setf (cl-ssl.handshake::handshake-state-tls13-psk hs-state) nil))
          (when (getf sh-data :pre-shared-key-selected)
            (setf (cl-ssl.handshake::handshake-state-tls13-psk-accepted hs-state) t))
          ;; TLS 1.3 HelloRetryRequest detection: either an explicit HRR
          ;; key_share (bare group, no key) or a full SH selecting a group
          ;; we did NOT send a share for.
          (when (or (getf sh-data :hrr-group)
                    (and (getf sh-data :key-share)
                         (not (assoc (car (getf sh-data :key-share))
                                     (cl-ssl.handshake::handshake-state-tls13-key-share-private
                                      hs-state)
                                     :test #'=))))
            (when (getf sh-data :hrr-group)
              ;; HRR names the group to use
              (setf (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
                    (getf sh-data :hrr-group)))
            (setf (cl-ssl.handshake::handshake-state-tls13-hrr hs-state) t))
          ;; TLS 1.3: store server key share
          (when (getf sh-data :key-share)
            (setf (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)
                  (cdr (getf sh-data :key-share)))
            (setf (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
                  (car (getf sh-data :key-share))))
          (when (getf sh-data :alpn)
            (setf (tls-context-negotiated-alpn ctx) (getf sh-data :alpn)))))))

(defun read-server-hello-done (stream hs-state)
  "Read ServerHelloDone and accumulate."
  (let ((record (cl-ssl.record::decode-record stream)))
    (unless record (error "Failed to read ServerHelloDone"))
    (let ((payload (cl-ssl.record::tls-record-payload record)))
      (when (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-server-hello-done+))
        (cl-ssl.handshake:append-handshake-message hs-state payload)))))

(defun tls-client-handshake (ctx stream)
  "Perform client-side TLS handshake."
  (let ((hs-state (tls-context-handshake-state ctx)))
    ;; Set max supported version (highest in context protocols)
    (let ((max-version (loop for p in (tls-context-protocols ctx)
                             maximize (case p
                                        (:tls-1.0 #x0301)
                                        (:tls-1.1 #x0302)
                                        (:tls-1.2 #x0303)
                                        (:tls-1.3 #x0304)
                                        (otherwise 0)))))
      (setf (cl-ssl.handshake::handshake-state-version hs-state)
            (or (and (plusp max-version) max-version) #x0303)))
    (setf (cl-ssl.handshake::handshake-state-client-random hs-state)
          (cl-ssl.crypto:generate-random-bytes 32))
    (when (tls-context-alpn-protocols ctx)
      (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state)
            (first (tls-context-alpn-protocols ctx))))
    (when (tls-context-hostname ctx)
      (setf (cl-ssl.handshake::handshake-state-hostname hs-state)
            (tls-context-hostname ctx)))
    ;; Pending PSK resumption offer: populate state BEFORE the CH is built
    ;; (the binder computation inside encode-client-hello needs the hash
    ;; type, which on resumption comes from the cached session's suite).
    (let ((pending (tls-context-pending-psk ctx)))
      (when pending
        ;; Record the offer on its own. The PSK itself is cleared below if the
        ;; server does not select it, so asking about it afterwards reports the
        ;; outcome rather than whether we offered.
        (setf (cl-ssl.handshake::handshake-state-tls13-psk-offered hs-state) t)
        (setf (cl-ssl.handshake::handshake-state-tls13-psk hs-state)
              (getf pending :psk)
              (cl-ssl.handshake::handshake-state-tls13-psk-ticket hs-state)
              (ironclad:hex-string-to-byte-array (getf pending :ticket-hex))
              (cl-ssl.handshake::handshake-state-tls13-psk-age-add hs-state)
              (or (getf pending :age-add) #(0 0 0 0))
              (cl-ssl.handshake::handshake-state-tls13-psk-issue-time hs-state)
              (or (getf pending :issue-time) (get-universal-time)))
        (when (getf pending :cipher-suite)
          (setf (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
                (tls13-suite-hash-type (getf pending :cipher-suite)))))
      (setf (tls-context-pending-psk ctx) nil))
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-client-hello hs-state))
    (read-server-hello-for-client stream hs-state ctx)
    ;; TLS 1.3 HelloRetryRequest: the server picked a group we did not
    ;; offer a share for. Replace our key shares with one for that group,
    ;; resend the ClientHello, and read the real ServerHello.
    (when (and (= (cl-ssl.handshake::handshake-state-version hs-state) #x0304)
               (cl-ssl.handshake::handshake-state-tls13-hrr hs-state))
      ;; RFC 8446 Section 4.4.1: replace CH1 in the transcript with the
      ;; synthetic message_hash entry before appending CH2.
      (let* ((msgs (cl-ssl.handshake::handshake-state-handshake-messages hs-state))
             (vec (make-array (length msgs) :element-type '(unsigned-byte 8))))
        (dotimes (i (length vec)) (setf (aref vec i) (aref msgs i)))
        ;; locate the HelloRetryRequest (the last server_hello message)
        (let ((pos 0) (hrr-start nil))
          (loop while (< pos (length vec))
                do (let* ((htype (aref vec pos))
                          (hlen (+ (* 256 (aref vec (+ pos 1)))
                                   (* 256 (aref vec (+ pos 2)))
                                   (aref vec (+ pos 3)))))
                     (when (= htype 2) (setf hrr-start pos))
                     (incf pos (+ 4 hlen))))
          (when hrr-start
            (cl-ssl.handshake::tls13-apply-hrr-transcript
             hs-state (subseq vec hrr-start)
             (cl-ssl.crypto:cipher-suite-prf-hash
              (or (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                  #xC02F))))))
      (let* ((group (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state))
             (curve (cond ((= group cl-ssl.handshake::+group-x25519+) :x25519)
                          ((= group cl-ssl.handshake::+group-secp384r1+) :secp384r1)
                          (t :secp256r1))))
        (multiple-value-bind (priv pub)
            (cl-ssl.crypto:ecdh-generate-key curve)
          ;; replace ALL shares with just the requested group; also clear
          ;; the negotiated suite so the resent CH offers the full list
          ;; again (RFC 8446 requires CH#2 suites to include the shared one)
          (setf (cl-ssl.handshake::handshake-state-tls13-key-share-private hs-state)
                (list (cons group priv))
                (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state)
                (list (cons group pub))
                (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
                group
                (cl-ssl.handshake::handshake-state-tls13-hrr hs-state)
                t
                (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                nil)
          ;; send CH#2 and read the real ServerHello
          (send-handshake-record stream hs-state
                                 (cl-ssl.handshake::encode-client-hello hs-state))
          (read-server-hello-for-client stream hs-state ctx)
          ;; CH#2 done; clear the HRR flag
          (setf (cl-ssl.handshake::handshake-state-tls13-hrr hs-state) nil))))
    ;; TLS 1.3 has a completely different flow after ServerHello
    (if (= (cl-ssl.handshake::handshake-state-version hs-state) #x0304)
        (tls13-client-handshake ctx stream)
        (progn
          (process-server-certificate stream hs-state ctx)
          (let ((negotiated-suite (cl-ssl.handshake::handshake-state-cipher-suite hs-state))
                (version (cl-ssl.handshake::handshake-state-version hs-state)))
            ;; ServerKeyExchange is only sent for ECDHE suites, not for RSA
            (when (ecdhe-cipher-suite-p negotiated-suite)
              (process-server-key-exchange stream hs-state))
            (read-server-hello-done stream hs-state)
            (cond
              ((rsa-cipher-suite-p negotiated-suite)
               ;; RSA key exchange: encrypt pre-master secret with server's RSA public key
               (let* ((pre-master-secret (cl-ssl.crypto:generate-pre-master-secret version))
                      (server-pub (cl-ssl.handshake::handshake-state-server-key-pub hs-state))
                      (encrypted-pms (cl-ssl.crypto:rsa-encrypt-pre-master-secret
                                      server-pub pre-master-secret))
                      (master-secret (derive-keys
                                      hs-state negotiated-suite pre-master-secret ctx version)))
                 (send-client-key-exchange-rsa stream hs-state encrypted-pms)
                 (send-client-finished stream hs-state ctx master-secret version)
                 (read-server-changespec-and-finished stream hs-state ctx master-secret version)))
              ((ecdhe-cipher-suite-p negotiated-suite)
               ;; ECDHE key exchange: generate ECDH key pair and perform key agreement
               (let ((group (curve-id-to-group
                             (or (cl-ssl.handshake::handshake-state-server-curve hs-state)
                                 #x0017))))
               (multiple-value-bind (private-key-x public-key-bytes)
                   (cl-ssl.crypto:ecdh-generate-key group)
                 (setf (cl-ssl.handshake::handshake-state-private-key hs-state) private-key-x)
                 (let* ((pre-master-secret (cl-ssl.crypto:ecdh-agree
                                            private-key-x
                                            (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                                            group))
                        (master-secret (derive-keys
                                         hs-state negotiated-suite pre-master-secret ctx version)))
                   (send-client-key-exchange stream hs-state public-key-bytes)
                   (send-client-finished stream hs-state ctx master-secret version)
                   (read-server-changespec-and-finished stream hs-state ctx master-secret version)))))
              (t (error "Unsupported cipher suite: ~A" negotiated-suite))))))
    ctx))

;;; TLS 1.3 handshake (RFC 8446)

(defparameter +tls13-debug-transcript-path+ nil
  "When non-nil (a pathname string), the raw handshake transcript bytes
are dumped to this path after each recompute. For debugging only.")

(defun tls13-cipher-suite-p (suite)
  "Check if cipher suite is a TLS 1.3 suite."
  (member suite (list cl-ssl.handshake::+tls13-aes-128-gcm-sha256+
                      cl-ssl.handshake::+tls13-aes-256-gcm-sha384+
                      cl-ssl.handshake::+tls13-chacha20-poly1305-sha256+
                      cl-ssl.handshake::+tls13-aes-128-ccm-sha256+
                      cl-ssl.handshake::+tls13-aes-128-ccm-8-sha256+)))

(defun tls13-suite-hash-type (suite)
  "Hash type for TLS 1.3 cipher suite: :sha384 for AES-256 suites, :sha256 otherwise."
  (if (= suite cl-ssl.handshake::+tls13-aes-256-gcm-sha384+)
      :sha384 :sha256))

(defun tls13-suite-aead (suite)
  "AEAD algorithm for a TLS 1.3 cipher suite."
  (cond
    ((= suite cl-ssl.handshake::+tls13-chacha20-poly1305-sha256+)
     :chacha20-poly1305)
    ((= suite cl-ssl.handshake::+tls13-aes-256-gcm-sha384+)
     :aes-256-gcm)
    (t :aes-128-gcm)))

(defun tls13-suite-key-length (suite &optional (hash-type :sha256))
  "Traffic key length for a TLS 1.3 cipher suite.
ChaCha20-Poly1305 always uses 32-byte keys regardless of hash."
  (if (= suite cl-ssl.handshake::+tls13-chacha20-poly1305-sha256+)
      32
      (ecase hash-type (:sha256 16) (:sha384 32))))

(defun tls13-recompute-transcript (hs-state)
  "Recompute transcript hash over all accumulated handshake messages.
When +tls13-debug-transcript-path+ is non-nil, dumps the raw transcript
bytes to that path after each recompute (useful for Wireshark-style
comparison with other implementations)."
  (when (and (boundp '+tls13-debug-transcript-path+)
             +tls13-debug-transcript-path+)
    (with-open-file (f +tls13-debug-transcript-path+
                       :element-type '(unsigned-byte 8)
                       :direction :output :if-exists :supersede)
      (write-sequence (cl-ssl.handshake::handshake-state-handshake-messages hs-state) f)))
  (let ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)))
    (setf (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)
          (ecase hash-type
            (:sha256 (cl-ssl.crypto:sha256
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state)))
            (:sha384 (cl-ssl.crypto:sha384
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state))))))
  hs-state)

(defun tls13-derive-handshake-keys (hs-state)
  "Derive TLS 1.3 handshake traffic keys from ECDH shared secret.
Requires transcript through ServerHello.
When a resumption PSK was accepted (server) or offered-and-accepted
(client), the early secret binds to it per RFC 8446 Section 7.1."
  (let* ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-len :element-type '(unsigned-byte 8) :initial-element 0))
         ;; early_secret = HKDF-Extract(salt=0, IKM=PSK-or-0)
         (early-secret (cl-ssl.crypto:tls13-extract-secret
                        zeros
                        (or (cl-ssl.handshake::handshake-state-tls13-psk hs-state)
                            zeros)
                        hash-type))
         ;; derived = Derive-Secret(early_secret, "derived", "")
         (derived (cl-ssl.crypto:tls13-derive-secret early-secret "derived"
                                                     (make-array 0 :element-type '(unsigned-byte 8))
                                                     hash-type))
         ;; handshake_secret = HKDF-Extract(derived, ECDHE)
         (handshake-secret (cl-ssl.crypto:tls13-extract-secret
                            derived
                            (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                            hash-type))
         (transcript (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))
         (key-len (tls13-suite-key-length
                   (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                   hash-type))
         ;; c/s hs traffic secrets
         (c-hs-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                        handshake-secret "c hs traffic" transcript hash-type))
         (s-hs-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                        handshake-secret "s hs traffic" transcript hash-type)))
    ;; Debug: dump key derivation inputs (placeholder, actual values set after)
    (with-open-file (f "/tmp/key-derive-debug.txt" :direction :output
                       :if-exists :supersede)
      (format f "client-random=~{~2,'0X~}~%" (coerce (cl-ssl.handshake::handshake-state-client-random hs-state) 'list))
      (format f "hash-type=~A~%" hash-type)
      (format f "shared-secret=~{~2,'0X~}~%" (coerce (cl-ssl.handshake::handshake-state-shared-secret hs-state) 'list))
      (format f "transcript-hash=~{~2,'0X~}~%" (coerce transcript 'list))
      (format f "early-secret=~{~2,'0X~}~%" (coerce early-secret 'list))
      (format f "derived=~{~2,'0X~}~%" (coerce derived 'list))
      (format f "handshake-secret=~{~2,'0X~}~%" (coerce handshake-secret 'list))
      (format f "c-hs-traffic=~{~2,'0X~}~%" (coerce c-hs-traffic 'list))
      (format f "s-hs-traffic=~{~2,'0X~}~%" (coerce s-hs-traffic 'list))
      (let ((msgs (cl-ssl.handshake::handshake-state-handshake-messages hs-state)))
        (format f "handshake-messages (~D bytes)=~{~2,'0X~}~%" (length msgs) (coerce msgs 'list))))
    (setf (cl-ssl.handshake::handshake-state-tls13-early-secret hs-state) early-secret)
    (setf (cl-ssl.handshake::handshake-state-master-secret hs-state) handshake-secret)
    (setf (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret hs-state) c-hs-traffic)
    (setf (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret hs-state) s-hs-traffic)
    (setf (cl-ssl.handshake::handshake-state-tls13-client-handshake-key hs-state)
          (cl-ssl.crypto:tls13-derive-traffic-key c-hs-traffic hash-type key-len))
    (setf (cl-ssl.handshake::handshake-state-tls13-client-handshake-iv hs-state)
          (cl-ssl.crypto:tls13-derive-traffic-iv c-hs-traffic hash-type))
    (setf (cl-ssl.handshake::handshake-state-tls13-server-handshake-key hs-state)
          (cl-ssl.crypto:tls13-derive-traffic-key s-hs-traffic hash-type key-len))
    (setf (cl-ssl.handshake::handshake-state-tls13-server-handshake-iv hs-state)
          (cl-ssl.crypto:tls13-derive-traffic-iv s-hs-traffic hash-type))
    ;; Debug: dump actual s-hs-key and s-hs-iv (after setf)
    (with-open-file (f "/tmp/key-derive-debug.txt" :direction :output
                       :if-exists :append)
      (format f "s-hs-key=~{~2,'0X~}~%" (coerce (cl-ssl.handshake::handshake-state-tls13-server-handshake-key hs-state) 'list))
      (format f "s-hs-iv=~{~2,'0X~}~%" (coerce (cl-ssl.handshake::handshake-state-tls13-server-handshake-iv hs-state) 'list)))
    handshake-secret))

(defun tls13-switch-to-app-keys (hs-state &optional transcript-hash)
  "Derive TLS 1.3 application traffic keys from master secret.
Per RFC 8446 Section 7.1 the app secrets cover ClientHello...server Finished,
so TRANSCRIPT-HASH must be the hash captured right after the server Finished
(NOT including the client Finished). Defaults to the current transcript."
  (let* ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-len :element-type '(unsigned-byte 8) :initial-element 0))
         (handshake-secret (cl-ssl.handshake::handshake-state-master-secret hs-state))
         (derived2 (cl-ssl.crypto:tls13-derive-secret handshake-secret "derived"
                                                      (make-array 0 :element-type '(unsigned-byte 8))
                                                      hash-type))
         (master-secret (cl-ssl.crypto:tls13-extract-secret derived2 zeros hash-type))
         (transcript (or transcript-hash
                         (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)))
         (c-ap-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                        master-secret "c ap traffic" transcript hash-type))
         (s-ap-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                        master-secret "s ap traffic" transcript hash-type)))
    (setf (cl-ssl.handshake::handshake-state-tls13-master-secret hs-state) master-secret)
    (setf (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret hs-state) c-ap-traffic)
    (setf (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret hs-state) s-ap-traffic)
    (let ((key-len (tls13-suite-key-length
                    (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                    hash-type)))
      (setf (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state)
            (cl-ssl.crypto:tls13-derive-traffic-key c-ap-traffic hash-type key-len))
      (setf (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state)
            (cl-ssl.crypto:tls13-derive-traffic-iv c-ap-traffic hash-type))
      (setf (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state)
            (cl-ssl.crypto:tls13-derive-traffic-key s-ap-traffic hash-type key-len)))
    (setf (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state)
          (cl-ssl.crypto:tls13-derive-traffic-iv s-ap-traffic hash-type))
    master-secret))

(defun tls13-write-keys (hs-state phase)
  "Return (values key iv) for writing in PHASE (:handshake or :application).
Server writes with server keys; client writes with client keys."
  (let ((server-p (cl-ssl.handshake::handshake-state-tls13-is-server hs-state)))
    (if (eq phase :application)
        (if server-p
            (values (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state))
            (values (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state)))
        (if server-p
            (values (cl-ssl.handshake::handshake-state-tls13-server-handshake-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-server-handshake-iv hs-state))
            (values (cl-ssl.handshake::handshake-state-tls13-client-handshake-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-client-handshake-iv hs-state))))))

(defun tls13-read-keys (hs-state phase)
  "Return (values key iv) for reading in PHASE (:handshake or :application).
Server reads peer (client) records with client keys; client reads server records."
  (let ((server-p (cl-ssl.handshake::handshake-state-tls13-is-server hs-state)))
    (if (eq phase :application)
        (if server-p
            (values (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state))
            (values (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state)))
        (if server-p
            (values (cl-ssl.handshake::handshake-state-tls13-client-handshake-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-client-handshake-iv hs-state))
            (values (cl-ssl.handshake::handshake-state-tls13-server-handshake-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-server-handshake-iv hs-state))))))

(defun tls13-send-record (stream hs-state content-type data &optional (phase :handshake))
  "Send encrypted record in TLS 1.3 format (server side).
Outer record always uses content type application_data and version 0x0303."
  (multiple-value-bind (key iv)
      (tls13-write-keys hs-state phase)
    (unless key (error "TLS 1.3 write keys not derived"))
    (let* ((seq-symbol (if (eq phase :application)
                           'app-write 'hs-write))
           (seq-num (case seq-symbol
                      (app-write (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state))
                      (otherwise (cl-ssl.handshake::handshake-state-tls13-handshake-write-seq hs-state))))
           (encrypted (cl-ssl.crypto:tls13-record-encrypt
                       key iv seq-num content-type data
                       (tls13-suite-aead
                        (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))))
      ;; Increment sequence number
      (case seq-symbol
        (app-write (incf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state)))
        (otherwise (incf (cl-ssl.handshake::handshake-state-tls13-handshake-write-seq hs-state))))
      ;; RFC 8446 Section 5.2: ALL protected records have outer type 23;
      ;; the real content type rides inside the encryption.
      (send-record stream encrypted
                   :content-type cl-ssl.record::+content-application-data+
                   :version #x0303))))

(defun tls13-recv-record (stream hs-state &optional (phase :handshake))
  "Read and decrypt a TLS 1.3 record (server side reads client records).
Skips compatibility ChangeCipherSpec records. Returns (values content-type plaintext)."
  (loop
    do (let ((record (cl-ssl.record::decode-record stream)))
         (unless record (error "Connection closed while reading TLS 1.3 record"))
         (let ((outer-type (cl-ssl.record::tls-record-content-type record)))
           (unless (= outer-type cl-ssl.record::+content-change-cipher-spec+)
             ;; Compatibility CCS records are skipped; process everything else
             (multiple-value-bind (key iv)
                 (tls13-read-keys hs-state phase)
               (unless key (error "TLS 1.3 read keys not derived"))
               (let ((seq-num (cl-ssl.handshake::handshake-state-tls13-handshake-read-seq hs-state)))
                 (multiple-value-bind (ct plaintext)
                     (cl-ssl.crypto:tls13-record-decrypt
                      key iv seq-num
                      (cl-ssl.record::tls-record-payload record)
                      (tls13-suite-aead
                       (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
                (unless ct
                  (with-open-file (f "/tmp/record-dump2.txt" :direction :output :if-exists :supersede)
                    (format f "seq=~A suite=#x~4,'0X~%" seq-num (cl-ssl.handshake::handshake-state-cipher-suite hs-state))
                    (format f "key=~{~2,'0X~}~%" (coerce key 'list))
                    (format f "iv=~{~2,'0X~}~%" (coerce iv 'list))
                    (format f "payload=~{~2,'0X~}~%" (coerce (cl-ssl.record::tls-record-payload record) 'list))
                    (format f "outer-type=~A~%" outer-type))
                  (error "TLS 1.3 record decryption failed (bad auth tag) seq=~A suite=#x~4,'0X key=~{~2,'0X~} iv=~{~2,'0X~}"
                                      seq-num
                                      (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                                      (coerce key 'list) (coerce iv 'list)))
                   (incf (cl-ssl.handshake::handshake-state-tls13-handshake-read-seq hs-state))
                   (return (values ct plaintext))))))))))

(defun tls13-send-handshake-message (stream hs-state message-bytes &optional (phase :handshake))
  "Append full handshake message to transcript, recompute hash, send encrypted."
  (cl-ssl.handshake:append-handshake-message hs-state message-bytes)
  (tls13-recompute-transcript hs-state)
  (tls13-send-record stream hs-state cl-ssl.record::+content-handshake+ message-bytes phase))

(defun tls13-recv-handshake-message (stream hs-state expected-type &optional (phase :handshake))
  "Read encrypted handshake message, verify type, append to transcript.
Returns the message payload (without header). Consumes any message that
was read ahead into the pending slot first."
  (multiple-value-bind (ptype ppayload)
      (tls13-pending-message-pop hs-state)
    (if ptype
        (progn
          (unless (= ptype expected-type)
            (error "Expected handshake message type ~A, got ~A"
                   expected-type ptype))
          (cl-ssl.handshake:append-handshake-message hs-state ppayload)
          (tls13-recompute-transcript hs-state)
          (subseq ppayload 4))
        (tls13-recv-handshake-message-fresh stream hs-state expected-type phase))))

(defun tls13-recv-handshake-message-fresh (stream hs-state expected-type phase)
  "Read a fresh encrypted record and extract one handshake message."
  (multiple-value-bind (ct payload)
      (tls13-recv-record stream hs-state phase)
    (unless (= ct cl-ssl.record::+content-handshake+)
      (error "Expected handshake record, got content type ~A" ct))
    (unless (= (aref payload 0) expected-type)
      (error "Expected handshake message type ~A, got ~A" expected-type (aref payload 0)))
    (cl-ssl.handshake:append-handshake-message hs-state payload)
    (tls13-recompute-transcript hs-state)
    (subseq payload 4)))

(defun tls13-pending-message-push (hs-state type payload)
  "Stash an already-decrypted handshake message for later consumption."
  (setf (cl-ssl.handshake::handshake-state-tls13-pending-message hs-state)
        (cons type payload)))

(defun tls13-pending-message-pop (hs-state)
  "Return (values type payload) of the stashed message or NIL."
  (let ((p (cl-ssl.handshake::handshake-state-tls13-pending-message hs-state)))
    (when p
      (setf (cl-ssl.handshake::handshake-state-tls13-pending-message hs-state) nil)
      (values (car p) (cdr p)))))

(defun tls13-peek-or-read-handshake (stream hs-state)
  "Return (values type payload) of the next handshake message without
transcript bookkeeping beyond what recv does. Uses the pending slot when
a message was already read ahead."
  (multiple-value-bind (type payload)
      (tls13-pending-message-pop hs-state)
    (if type
        (values type payload)
        (multiple-value-bind (ct payload)
            (tls13-recv-record stream hs-state :handshake)
          (unless (= ct cl-ssl.record::+content-handshake+)
            (error "Expected handshake record, got ~A" ct))
          ;; A record may contain several handshake messages; split them.
          ;; Each entry's cdr is the FULL message (header included) so that
          ;; consumers treat pending and fresh messages identically.
          (let ((msgs nil)
                (pos 0))
            (loop while (< pos (length payload))
                  do (let* ((len (logior (ash (aref payload (+ pos 1)) 16)
                                         (ash (aref payload (+ pos 2)) 8)
                                         (aref payload (+ pos 3))))
                            (total (+ 4 len)))
                       (push (cons (aref payload pos)
                                   (subseq payload pos (+ pos total)))
                             msgs)
                       (incf pos total)))
            (setf msgs (nreverse msgs))
            ;; first message is the answer, rest go to pending in order
            (let ((first (first msgs)))
              (dolist (m (rest msgs))
                (tls13-pending-message-push hs-state (car m) (cdr m)))
              (values (car first) (cdr first))))))))

(defun tls13-compute-finished (hs-state traffic-secret)
  "Compute TLS 1.3 Finished verify data over current transcript."
  (cl-ssl.crypto:tls13-compute-finished-verify-data
   traffic-secret
   (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)
   (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)))

(defun tls13-server-hello-is-hrr-p (hs-state)
  "T if we are about to send a HelloRetryRequest: the selected group has
no matching client share (server chose a group the client must now use)."
  (not (assoc (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
              (list (cl-ssl.handshake::handshake-state-tls13-peer-key-share
                     hs-state))
              :test #'=)))

(defparameter +tls13-hrr-random+
  #(#xCF #x21 #xAD #x74 #xE5 #x9A #x61 #x11 #xBE #x1D #x8C #x02 #x1E #x65 #xB8 #x91
    #xC2 #xA2 #x11 #x16 #x7A #xBB #x8C #x5E #x07 #x9E #x09 #xE2 #xC8 #xA8 #x33 #x9C)
  "The special HelloRetryRequest random value (RFC 8446 Section 4.1.3).")

(defun tls13-send-hello-retry-request (stream hs-state)
  "Send a HelloRetryRequest: a ServerHello whose random is the special HRR
value and whose key_share carries ONLY the selected group (RFC 8446
Sections 4.1.2/4.1.4). Appends to transcript."
  ;; The HRR key_share is the bare group with no key material; the random
  ;; MUST be the fixed HRR magic value so the client recognizes it.
  (let ((saved-pub (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state))
        (saved-random (cl-ssl.handshake::handshake-state-server-random hs-state)))
    ;; Empty public key signals HRR: encode-server-hello-extensions emits
    ;; a bare 2-byte group with no key exchange data (matching OpenSSL).
    (setf (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state)
          nil
          (cl-ssl.handshake::handshake-state-server-random hs-state)
          +tls13-hrr-random+)
    (let ((sh-msg (cl-ssl.handshake::encode-server-hello hs-state)))
      (setf (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state)
            saved-pub
            (cl-ssl.handshake::handshake-state-server-random hs-state)
            saved-random)
      (send-record stream sh-msg
                   :content-type cl-ssl.record::+content-handshake+
                   :version #x0303)
      (cl-ssl.handshake:append-handshake-message hs-state sh-msg)
      (tls13-recompute-transcript hs-state)
      sh-msg)))

(defun tls13-read-second-client-hello (stream hs-state ctx)
  "After HRR, read the client's updated ClientHello (plaintext), update
the transcript and the key-share state from it."
  (loop
    do (let ((record (cl-ssl.record::decode-record stream)))
         (unless record (error "Connection closed waiting for post-HRR ClientHello"))
         ;; skip compatibility CCS
         (unless (= (cl-ssl.record::tls-record-content-type record)
                    cl-ssl.record::+content-change-cipher-spec+)
           (let ((payload (cl-ssl.record::tls-record-payload record)))
             (unless (= (aref payload 0)
                        cl-ssl.handshake::+handshake-client-hello+)
               (error "Expected ClientHello after HelloRetryRequest"))
             (cl-ssl.handshake:append-handshake-message hs-state payload)
             (tls13-recompute-transcript hs-state)
             (let* ((ch-body (subseq payload 4))
                    (client-hello (cl-ssl.handshake::decode-client-hello ch-body))
                    (ks (getf client-hello :key-shares)))

               (unless ks
                 (error "Post-HRR ClientHello lacks key_share"))
               ;; take the share matching our selected group
               (let ((entry (assoc (cl-ssl.handshake::handshake-state-tls13-selected-group
                                    hs-state)
                                   ks :test #'=)))
                 (unless entry
                   (error "Post-HRR ClientHello still lacks selected group"))
                 (setf (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)
                       (cdr entry))))
             (return (values)))))))

(defun tls13-group-keyword (group)
  "The crypto keyword for a TLS named-group ID, defaulting to secp256r1."
  (cond ((= group cl-ssl.handshake::+group-x25519+) :x25519)
        ((= group cl-ssl.handshake::+group-secp384r1+) :secp384r1)
        (t :secp256r1)))

(defun tls13-server-maybe-hrr (stream hs-state ctx)
  "HelloRetryRequest, if the context wants a group the client did not offer.
Must run before any key work, and leaves the second ClientHello in HS-STATE."
  (when (and (tls-context-preferred-group ctx)
             (/= (tls-context-preferred-group ctx)
                 (cl-ssl.handshake::handshake-state-tls13-selected-group
                  hs-state)))
    (setf (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
          (tls-context-preferred-group ctx))
    (let ((hrr-msg (tls13-send-hello-retry-request stream hs-state)))
      ;; RFC 8446 Section 4.4.1: synthetic message_hash replaces CH1
      (cl-ssl.handshake::tls13-apply-hrr-transcript
       hs-state hrr-msg
       (cl-ssl.crypto:cipher-suite-prf-hash
        (cl-ssl.handshake::handshake-state-cipher-suite hs-state))))
    ;; middlebox compat: CCS after HRR
    (send-record stream #(#x01)
                 :content-type cl-ssl.record::+content-change-cipher-spec+
                 :version #x0303)
    (tls13-read-second-client-hello stream hs-state ctx))
)

(defun tls13-server-key-exchange (hs-state)
  "Generate the server key pair for the selected group and agree on the
shared secret with the client share already in HS-STATE."
  (let ((group (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state))
        (curve (tls13-group-keyword
                (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state))))
    (multiple-value-bind (priv pub)
        (cl-ssl.crypto:ecdh-generate-key curve)
      (setf (cl-ssl.handshake::handshake-state-tls13-key-share-private hs-state) priv)
      (setf (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state) pub)
      (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
            (cl-ssl.crypto:ecdh-agree
             priv
             (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)
             curve)))))

(defun tls13-send-server-hello (stream hs-state)
  "ServerHello in plaintext, then the middlebox-compat ChangeCipherSpec.
The pre_shared_key extension is included iff a PSK binder was accepted."
  (when (null (cl-ssl.handshake::handshake-state-server-random hs-state))
    (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
          (cl-ssl.crypto:generate-random-bytes 32)))
  (when (cl-ssl.handshake::handshake-state-tls13-psk hs-state)
    (setf (cl-ssl.handshake::handshake-state-tls13-psk-accepted hs-state) t))
  (let ((sh-msg (cl-ssl.handshake::encode-server-hello hs-state)))
    (send-record stream sh-msg :content-type cl-ssl.record::+content-handshake+
                 :version #x0303)
    (cl-ssl.handshake:append-handshake-message hs-state sh-msg)
    (tls13-recompute-transcript hs-state)
    ;; RFC 8446 Section 5: middlebox compatibility — send ChangeCipherSpec
    ;; immediately after ServerHello. This is a separate record (ct=20) with
    ;; a single byte 0x01. It is NOT a handshake message and is NOT included
    ;; in the transcript hash. Many TLS 1.3 implementations (OpenSSL, Python
    ;; ssl) require this record and will abort the handshake without it.
    (send-record stream #(#x01)
                 :content-type cl-ssl.record::+content-change-cipher-spec+
                 :version #x0303))
)

(defun tls13-send-encrypted-extensions (stream hs-state ctx)
  "EncryptedExtensions carrying the ALPN selection, if one was negotiated.
An OCSP response we hold is recorded for the staple in the Certificate, not
emitted here: some deployed stacks reject status_request in EE."
  (let* ((client-wants-status
           (cl-ssl.handshake::handshake-state-tls13-client-status-request hs-state))
         (ocsp (tls-context-ocsp-response ctx))
         (ee-parts nil))
    ;; NOTE: we deliberately do NOT emit status_request in EE — some
    ;; widely deployed stacks reject it there. The staple itself rides
    ;; in the leaf certificate entry of the Certificate message.
    (when (and client-wants-status ocsp)
      (setf (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state) ocsp))
    (when (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state)
      (push (encode-alpn-extension-for-server-hello
             (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state))
            ee-parts))
    (tls13-send-handshake-message stream hs-state
                                  (cl-ssl.handshake::encode-encrypted-extensions
                                   (apply #'concatenate
                                          '(vector (unsigned-byte 8))
                                          ee-parts))))
)

(defun tls13-maybe-request-client-cert (stream hs-state ctx)
  "Send CertificateRequest when the context asks for client authentication.
The client echoes this request context in its Certificate."
  (let ((want-client-cert (member (tls-context-verify-mode ctx)
                                  '(:peer :fail-if-no-peer-cert))))
    (when want-client-cert
      (let ((req-context (cl-ssl.crypto:generate-random-bytes 16)))
        (setf (cl-ssl.handshake::handshake-state-tls13-cert-request-context
               hs-state)
              req-context)
        (tls13-send-handshake-message
         stream hs-state
         (cl-ssl.handshake::encode-certificate-request req-context)))))
)

(defun tls13-send-server-certificate (stream hs-state ctx)
  "Our Certificate, with the OCSP response stapled if we have one to staple."
  (unless (tls-context-certificate ctx)
    (error "TLS 1.3 server requires a certificate"))
  (let ((leaf (tls-context-certificate ctx))
        (ocsp (and (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)
                   (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state))))
    (tls13-send-handshake-message stream hs-state
                                  (cl-ssl.handshake::encode-tls13-certificate
                                   (list (if ocsp
                                             (list :der leaf :ocsp ocsp)
                                             leaf)))))
)

(defun tls13-send-server-certificate-verify (stream hs-state ctx)
  "CertificateVerify: our signature over the transcript through Certificate."
  (let ((private-key-plist (or (tls-context-private-key-plist ctx)
                               (error "TLS 1.3 server requires a private key"))))
    (multiple-value-bind (algo signature)
        (cl-ssl.crypto:tls13-sign-certificate-verify
         private-key-plist
         cl-ssl.crypto:+tls13-cert-verify-context-server+
         (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))
      (tls13-send-handshake-message stream hs-state
                                    (cl-ssl.handshake::encode-certificate-verify
                                     algo signature))))
)

(defun tls13-send-server-finished (stream hs-state)
  "Finished under the server handshake traffic secret."
  (let ((verify-data (tls13-compute-finished
                      hs-state
                      (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret hs-state))))
    (tls13-send-handshake-message stream hs-state
                                  (cl-ssl.handshake::encode-finished verify-data)))
)

(defun tls13-read-client-certificate (stream hs-state ctx)
  "Read and check the client Certificate and CertificateVerify, when we asked
for one. The CertificateVerify is signed with the CLIENT context string and
covers the transcript through the client Certificate."
  (when (cl-ssl.handshake::handshake-state-tls13-cert-request-context hs-state)
    (let ((req-ctx (cl-ssl.handshake::handshake-state-tls13-cert-request-context
                    hs-state)))
      ;; client Certificate (context echoes ours)
      (let ((cert-payload (tls13-recv-handshake-message
                           stream hs-state cl-ssl.handshake::+handshake-certificate+)))
        (setf (cl-ssl.handshake::handshake-state-tls13-client-cert-received hs-state) t)
        (process-client-certificate cert-payload req-ctx ctx))
      ;; client CertificateVerify over transcript through its Certificate,
      ;; signed with the CLIENT context string
      (let* ((transcript-before-cv (copy-seq
                                    (cl-ssl.handshake::handshake-state-tls13-transcript-hash
                                     hs-state)))
             (cv-payload (tls13-recv-handshake-message
                          stream hs-state
                          cl-ssl.handshake::+handshake-certificate-verify+))
             (cv-algo (logior (ash (aref cv-payload 0) 8) (aref cv-payload 1)))
             (cv-len (logior (ash (aref cv-payload 2) 8) (aref cv-payload 3)))
             (cv-sig (subseq cv-payload 4 (+ 4 cv-len))))
        (unless (and (> cv-len 0)
                     (cl-ssl.crypto:tls13-verify-certificate-verify
                      (cl-ssl.handshake::handshake-state-client-key-pub hs-state)
                      cv-algo
                      cl-ssl.crypto:+tls13-cert-verify-context-client+
                      transcript-before-cv
                      cv-sig))
          (error "TLS 1.3 client CertificateVerify verification failed")))))
)

(defun tls13-read-client-finished (stream hs-state ctx)
  "Read and verify client Finished. It covers the transcript NOT including
itself, so the hash is captured before the message is read."
  (let* ((transcript-before-fin (copy-seq
                                 (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)))
         (fin-payload (tls13-recv-handshake-message
                       stream hs-state cl-ssl.handshake::+handshake-finished+))
         (expected (cl-ssl.crypto:tls13-compute-finished-verify-data
                    (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret hs-state)
                    transcript-before-fin
                    (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))))
    (unless (equalp fin-payload expected)
      (error "TLS 1.3 client Finished verification failed"))
    ;; Enforce fail-if-no-peer-cert AFTER a clean handshake
    (when (and (eq (tls-context-verify-mode ctx) :fail-if-no-peer-cert)
               (not (cl-ssl.handshake::handshake-state-tls13-client-cert-received
                     hs-state)))
      (error "Client did not provide a certificate")))
)

(defun tls13-server-handshake (ctx stream)
  "Perform server-side TLS 1.3 handshake (RFC 8446). One step per flight."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (setf (cl-ssl.handshake::handshake-state-tls13-is-server hs-state) t)
    ;; 1. The ClientHello is read by the caller, so we start at the point
    ;; where the transcript already holds it.
    (tls13-server-maybe-hrr stream hs-state ctx)
    ;; 2-3. Key agreement, then the plaintext ServerHello flight.
    (tls13-server-key-exchange hs-state)
    (tls13-send-server-hello stream hs-state)
    ;; 4. Handshake traffic keys protect everything from here on.
    (tls13-derive-handshake-keys hs-state)
    ;; 5-8. Our encrypted flight: EE, optional CertificateRequest, Certificate,
    ;; CertificateVerify, Finished.
    (tls13-send-encrypted-extensions stream hs-state ctx)
    (tls13-maybe-request-client-cert stream hs-state ctx)
    (tls13-send-server-certificate stream hs-state ctx)
    (tls13-send-server-certificate-verify stream hs-state ctx)
    (tls13-send-server-finished stream hs-state)
    ;; 9. Application secrets are derived from the transcript through our
    ;; Finished, so snapshot the hash before reading anything else.
    (let ((th-after-sfin (copy-seq
                          (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))))
      (setf (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin hs-state)
            th-after-sfin)
      (setf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state) 0)
      ;; 10-10b. The client's flight, if we asked for authentication.
      (tls13-read-client-certificate stream hs-state ctx)
      (tls13-read-client-finished stream hs-state ctx)
      ;; 11. Application traffic keys, and encryption is now live.
      (tls13-switch-to-app-keys hs-state th-after-sfin)
      (setf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state) 0)
      (setf (tls-context-write-state ctx) :tls13)
      (setf (tls-context-read-state ctx) :tls13))
    ctx))

(defun process-client-certificate (cert-payload req-ctx ctx)
  "Parse a TLS 1.3 client Certificate message body and verify it.
CERT-PAYLOAD is the message without the handshake header:
request_context_len(1) + context + cert_list_len(3) + entries.
The echoed context must match REQ-CTX. An empty certificate list is
allowed unless verify-mode is :fail-if-no-peer-cert."
  (let ((pos 0)
        (ctx-len (aref cert-payload 0)))
    ;; The client must echo our request context verbatim
    (unless (= ctx-len (length req-ctx))
      (error "Client certificate request context length mismatch"))
    (dotimes (i ctx-len)
      (unless (= (aref cert-payload (+ 1 i)) (aref req-ctx i))
        (error "Client certificate request context mismatch")))
    (incf pos (+ 1 ctx-len))
    (when (> (length cert-payload) (+ pos 2))
      (let ((chain-len (logior (ash (aref cert-payload pos) 16)
                               (ash (aref cert-payload (+ pos 1)) 8)
                               (aref cert-payload (+ pos 2)))))
        (incf pos 3)
        (if (zerop chain-len)
            ;; Empty list: no client cert presented
            (when (eq (tls-context-verify-mode ctx) :fail-if-no-peer-cert)
              (error "Client did not provide a required certificate"))
            (let ((certs nil))
              ;; parse entries: len(3)+der+ext_len(2)
              (let ((end (+ pos chain-len)))
                (loop while (< pos end)
                      do (let* ((cert-len (logior (ash (aref cert-payload pos) 16)
                                                  (ash (aref cert-payload (+ pos 1)) 8)
                                                  (aref cert-payload (+ pos 2))))
                                (der (subseq cert-payload (+ pos 3)
                                             (+ pos 3 cert-len))))
                           (incf pos 3)
                           (incf pos cert-len)
                           (incf pos 2) ; extensions
                           (push (cl-ssl.x509:parse-certificate der) certs))))
              (setf certs (nreverse certs))
              (when certs
                (let ((leaf (first certs)))
                  ;; hostname N/A for clients; verify chain when :peer
                  (when (eq (tls-context-verify-mode ctx) :peer)
                    (let ((ca-store (tls-context-ca-certificates ctx)))
                      (unless ca-store
                        (error "No CA certificates loaded for verification"))
                      (cl-ssl.x509:verify-certificate-chain
                       certs ca-store :verify-hostname nil)))
                  ;; extract public key for CertificateVerify check
                  (let* ((pub-info (cl-ssl.x509:x509-certificate-public-key leaf))
                         (key-bytes (if (listp pub-info)
                                        (getf pub-info :key-bytes)
                                        pub-info)))
                    (setf (cl-ssl.handshake::handshake-state-client-key-pub
                           (tls-context-handshake-state ctx))
                          (if (eq (cl-ssl.x509:public-key-type pub-info) :rsa)
                              (cl-ssl.x509:parse-rsa-public-key key-bytes)
                              key-bytes)))))))))))

(defun tls13-send-new-session-ticket (ctx &key (lifetime 7200))
  "Send a NewSessionTicket post-handshake (RFC 8446 Section 4.6.1) and
record the resumption PSK in the context session cache keyed by ticket.
The PSK is derived from the resumption master secret and ticket nonce so
a later ClientHello offering this ticket can resume the session."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (ticket (cl-ssl.crypto:generate-random-bytes 32))
         (age-add (cl-ssl.crypto:generate-random-bytes 4))
         (nonce (make-array 0 :element-type '(unsigned-byte 8)))
         (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         ;; resumption_master_secret covers ClientHello...server Finished
         (rms (cl-ssl.crypto:tls13-resumption-master-secret
               (cl-ssl.handshake::handshake-state-tls13-master-secret hs-state)
               (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin hs-state)
               hash-type))
         (psk (cl-ssl.crypto:tls13-resumption-psk rms nonce hash-type)))
    (tls13-send-record
     (tls-context-stream ctx) hs-state cl-ssl.record::+content-handshake+
     (cl-ssl.handshake::encode-new-session-ticket ticket lifetime age-add nonce)
     :application)
    ;; Server-side session storage for later resumption
    (let ((cache (tls-context-session-cache ctx)))
      (when cache
        (bordeaux-threads:with-lock-held
            ((tls-context-session-cache-lock ctx))
          (setf (gethash (bytes->hex-string ticket) cache)
              (list :lifetime lifetime
                    :age-add age-add
                    :nonce nonce
                    :psk psk
                    :cipher-suite
                    (cl-ssl.handshake::handshake-state-cipher-suite hs-state))))))
    ticket))

(defun tls13-recv-new-session-ticket (ctx)
  "Read one post-handshake NewSessionTicket and store it in the context
session cache. Returns the ticket bytes or NIL if the record was not a
handshake message carrying a ticket."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (read-keys (multiple-value-list (tls13-app-read-keys hs-state))))
    (destructuring-bind (key iv) read-keys
      (let ((seq-num (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state)))
        (multiple-value-bind (ct plaintext)
            (cl-ssl.crypto:tls13-record-decrypt
             key iv seq-num
             (cl-ssl.record::tls-record-payload
              (or (cl-ssl.record::decode-record (tls-context-stream ctx))
                  (error "No record for session ticket")))
             (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
          (when (and (= ct cl-ssl.record::+content-handshake+)
                     (= (aref plaintext 0) cl-ssl.handshake::+handshake-new-session-ticket+))
            (incf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state))
            (let ((nst (cl-ssl.handshake::decode-new-session-ticket
                        (subseq plaintext 4))))
              ;; Derive the same resumption PSK the server stored and keep it
              ;; client-side keyed by ticket for a future resumption attempt.
              (let* ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
                     (rms (cl-ssl.crypto:tls13-resumption-master-secret
                           (cl-ssl.handshake::handshake-state-tls13-master-secret hs-state)
                           (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin hs-state)
                           hash-type))
                     (psk (cl-ssl.crypto:tls13-resumption-psk
                           rms (getf nst :nonce) hash-type))
                     (cache (tls-context-session-cache ctx)))
                (when cache
                  (bordeaux-threads:with-lock-held
                      ((tls-context-session-cache-lock ctx))
                    (setf (gethash (bytes->hex-string (getf nst :ticket)) cache)
                          (list :lifetime (getf nst :lifetime)
                              :age-add (getf nst :age-add)
                              :nonce (getf nst :nonce)
                              :psk psk
                              :issue-time (get-universal-time)
                              :cipher-suite
                              (cl-ssl.handshake::handshake-state-cipher-suite hs-state))))))
              (getf nst :ticket))))))))

(defun bytes->hex-string (bytes)
  (format nil "~{~2,'0X~}" (coerce bytes 'list)))

(defun tls13-session-entry-valid-p (entry &optional (now (get-universal-time)))
  "T if a session cache ENTRY has not expired."
  (and entry
       (let ((lifetime (getf entry :lifetime)))
         (or (null lifetime) (zerop lifetime)
             (let ((issued (getf entry :issue-time)))
               (or (null issued)
                   (< (- now issued) lifetime)))))))

(defun tls13-set-resumption-ticket (ctx ticket-hex)
  "Arrange for the next client handshake on CTX to offer TLS 1.3 PSK
resumption using TICKET-HEX (a ticket previously received via
tls13-recv-new-session-ticket and stored in CTX's session cache).
Expired tickets are treated as absent.
Returns CTX. Signals an error if no valid such ticket is cached."
  (let* ((cache (tls-context-session-cache ctx))
         (entry (and cache (gethash ticket-hex cache))))
    (unless (tls13-session-entry-valid-p entry)
      (error "No valid cached session for ticket ~A" ticket-hex))
    (setf (tls-context-pending-psk ctx)
          (list :psk (getf entry :psk)
                :ticket-hex ticket-hex
                :age-add (getf entry :age-add)
                :issue-time (getf entry :issue-time)
                :cipher-suite (getf entry :cipher-suite)))
    ctx))

(defun tls13-resumption-offered-p (ctx)
  "T if the last client handshake offered a resumption PSK.

This reports the offer, not the outcome: the PSK itself is dropped from the
handshake state when the server declines it, so a handshake that offered and
was refused reads as T here and nil in tls13-resumption-accepted-p."
  (not (null (cl-ssl.handshake::handshake-state-tls13-psk-offered
              (tls-context-handshake-state ctx)))))

(defun tls13-resumption-accepted-p (ctx)
  "T if the peer accepted our PSK offer in the last client handshake."
  (not (null (cl-ssl.handshake::handshake-state-tls13-psk-accepted
              (tls-context-handshake-state ctx)))))

(defun tls13-client-handshake (ctx stream)
  "Perform client-side TLS 1.3 handshake (RFC 8446).
ClientHello has already been sent by the caller."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (setf (cl-ssl.handshake::handshake-state-tls13-is-server hs-state) nil)
    ;; Hash type comes from the negotiated cipher suite
    (setf (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
          (tls13-suite-hash-type (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
    ;; Transcript covers ClientHello..ServerHello (appended by earlier steps)
    (tls13-recompute-transcript hs-state)
    ;; 1. Compute shared secret using the private key for the group the
    ;; server selected in its key_share
    (let* ((selected (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state))
           (curve (cond ((= selected cl-ssl.handshake::+group-x25519+) :x25519)
                        ((= selected cl-ssl.handshake::+group-secp384r1+) :secp384r1)
                        (t :secp256r1)))
           (priv-entry (assoc selected
                              (cl-ssl.handshake::handshake-state-tls13-key-share-private
                               hs-state)
                              :test #'=))
           (peer-share (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)))
      (unless priv-entry
        (error "Server selected group ~A for which we sent no share" selected))
      ;; DEBUG: dump ECDH inputs
      (with-open-file (f "/tmp/ecdh-debug.txt" :direction :output
                         :if-exists :supersede)
        (format f "client-random=~{~2,'0X~}~%" (coerce (cl-ssl.handshake::handshake-state-client-random hs-state) 'list))
        (format f "selected-group=0x~4,'0X~%" selected)
        (format f "curve=~A~%" curve)
        (format f "priv-entry-key-len=~A~%" (length (cdr priv-entry)))
        (format f "priv-key=~{~2,'0X~}~%" (coerce (cdr priv-entry) 'list))
        (format f "peer-key-len=~A~%" (length peer-share))
        (format f "peer-key=~{~2,'0X~}~%" (coerce peer-share 'list)))
      (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
            (cl-ssl.crypto:ecdh-agree
             (cdr priv-entry)
             peer-share
             curve))
      ;; DEBUG: dump ECDH result
      (with-open-file (f "/tmp/ecdh-debug.txt" :direction :output
                         :if-exists :append)
        (format f "shared-secret=~{~2,'0X~}~%" (coerce (cl-ssl.handshake::handshake-state-shared-secret hs-state) 'list))))
    ;; 2. Derive handshake traffic keys (transcript is CH..SH)
    (tls13-derive-handshake-keys hs-state)
    ;; 3. EncryptedExtensions (may carry ALPN selection)
    (let ((ee-payload (tls13-recv-handshake-message stream hs-state
                                                    cl-ssl.handshake::+handshake-encrypted-extensions+)))
      ;; EE body: extensions_length(2) + extension TLVs; parse-tls13-extensions
      ;; reads the outer length itself when invoked at position 0
      (when (>= (length ee-payload) 2)
        (let ((exts (cl-ssl.handshake::parse-tls13-extensions ee-payload 0)))
          (when (getf exts :alpn)
            (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state)
                  (first (getf exts :alpn)))
            (setf (tls-context-negotiated-alpn ctx)
                  (first (getf exts :alpn)))))))
    ;; 3b. Optional CertificateRequest from server (client auth).
    ;; It arrives right after EncryptedExtensions, before the server's own
    ;; Certificate. Read ahead one message; stash non-CR messages back.
    (multiple-value-bind (next-type next-payload)
        (tls13-peek-or-read-handshake stream hs-state)
      (if (= next-type cl-ssl.handshake::+handshake-certificate-request+)
          (progn
            (cl-ssl.handshake:append-handshake-message hs-state next-payload)
            (tls13-recompute-transcript hs-state)
            (setf (cl-ssl.handshake::handshake-state-tls13-cert-request-context
                   hs-state)
                  (cl-ssl.handshake::decode-certificate-request
                   (subseq next-payload 4))))
          ;; not a request: push back for the regular flow
          (tls13-pending-message-push hs-state next-type next-payload)))
    ;; 4. Certificate - parse and verify like TLS 1.2
    (let ((cert-payload (tls13-recv-handshake-message
                         stream hs-state cl-ssl.handshake::+handshake-certificate+)))
      (process-tls13-certificate cert-payload hs-state ctx))
    ;; 5. CertificateVerify - signature covers transcript NOT including this message,
    ;; so capture the hash before receiving it
    (let* ((transcript-before-cv (copy-seq
                                  (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)))
           (cv-payload (tls13-recv-handshake-message
                        stream hs-state cl-ssl.handshake::+handshake-certificate-verify+))
           (algo (logior (ash (aref cv-payload 0) 8) (aref cv-payload 1)))
           (sig-len (logior (ash (aref cv-payload 2) 8) (aref cv-payload 3)))
           (signature (subseq cv-payload 4 (+ 4 sig-len))))
      (unless (cl-ssl.crypto:tls13-verify-certificate-verify
               (cl-ssl.handshake::handshake-state-server-key-pub hs-state)
               algo
               cl-ssl.crypto:+tls13-cert-verify-context-server+
               transcript-before-cv
               signature)
        (error "TLS 1.3 CertificateVerify verification failed")))
    ;; 6. Server Finished - verify BEFORE updating transcript with it
    (let* ((transcript-before-fin (copy-seq
                                   (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)))
           (expected (cl-ssl.crypto:tls13-compute-finished-verify-data
                      (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret hs-state)
                      transcript-before-fin
                      (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))))
      (let ((fin-payload (tls13-recv-handshake-message
                          stream hs-state cl-ssl.handshake::+handshake-finished+)))
        (unless (equalp fin-payload expected)
          (error "TLS 1.3 server Finished verification failed"))))
    ;; Capture transcript through server Finished for app secrets
    ;; (must NOT include our own Finished per RFC 8446 Section 7.1)
    (let ((th-after-sfin (copy-seq
                          (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))))
      (setf (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin hs-state)
            th-after-sfin)
      ;; 6b. Client authentication: respond to a CertificateRequest with our
      ;; Certificate + CertificateVerify before the Finished.
      (when (cl-ssl.handshake::handshake-state-tls13-cert-request-context hs-state)
        (unless (tls-context-certificate ctx)
          (error "Server requested a certificate but none is loaded"))
        ;; Certificate with echoed request context
        (tls13-send-handshake-message
         stream hs-state
         (cl-ssl.handshake::encode-tls13-certificate
          (list (tls-context-certificate ctx))
          (cl-ssl.handshake::handshake-state-tls13-cert-request-context hs-state)))
        ;; CertificateVerify over transcript through our Certificate,
        ;; signed with the CLIENT context string
        (multiple-value-bind (cv-algo cv-sig)
            (cl-ssl.crypto:tls13-sign-certificate-verify
             (tls-context-private-key-plist ctx)
             cl-ssl.crypto:+tls13-cert-verify-context-client+
             (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))
          (declare (ignore cv-algo))
          (tls13-send-handshake-message
           stream hs-state
           (cl-ssl.handshake::encode-certificate-verify
            cl-ssl.crypto:+tls13-sig-algo-rsa-pss-rsae-sha256+
            cv-sig))))
      ;; 7. Send client Finished (client handshake write keys)
      (let ((verify-data (tls13-compute-finished
                          hs-state
                          (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret hs-state))))
        (tls13-send-handshake-message stream hs-state
                                      (cl-ssl.handshake::encode-finished verify-data)))
      ;; 8. Derive application keys (ClientHello...server Finished)
      (tls13-switch-to-app-keys hs-state th-after-sfin))
    (setf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state) 0)
    (setf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state) 0)
    ;; Mark encryption active for tls-encrypt/tls-decrypt
    (setf (tls-context-write-state ctx) :tls13)
    (setf (tls-context-read-state ctx) :tls13)
    ctx))

(defun process-tls13-certificate (cert-payload hs-state ctx)
  "Parse TLS 1.3 Certificate message payload (without header) and verify.
Format: request_context_len(1) + context + certs_len(3) + entries."
  (let ((pos 0)
        (ctx-len (aref cert-payload 0)))
    (incf pos) (incf pos ctx-len)
    (let ((chain-len (logior (ash (aref cert-payload pos) 16)
                             (ash (aref cert-payload (+ pos 1)) 8)
                             (aref cert-payload (+ pos 2)))))
      (incf pos 3)
      (let ((chain-end (+ pos chain-len))
            (certs nil))
        (loop while (< pos chain-end)
              do (let* ((cert-len (logior (ash (aref cert-payload pos) 16)
                                          (ash (aref cert-payload (+ pos 1)) 8)
                                          (aref cert-payload (+ pos 2))))
                        (der (subseq cert-payload (+ pos 3) (+ pos 3 cert-len))))
                   (incf pos 3)
                   (incf pos cert-len)
                   ;; Per-certificate extensions: may carry a stapled OCSP
                   ;; response as a status_request extension
                   (let* ((exts-len (logior (ash (aref cert-payload pos) 8)
                                            (aref cert-payload (+ pos 1))))
                          (exts-end (+ pos 2 exts-len))
                          (scan (+ pos 2)))
                     (incf pos 2)
                     (loop while (< scan exts-end)
                           do (let* ((et (logior (ash (aref cert-payload scan) 8)
                                                 (aref cert-payload (+ scan 1))))
                                     (el (logior (ash (aref cert-payload (+ scan 2)) 8)
                                                 (aref cert-payload (+ scan 3)))))
                                ;; status_request: type(1)=ocsp + len(3) + resp
                                (when (= et cl-ssl.handshake::+ext-status-request+
                                          )
                                  (when (>= el 4)
                                    (setf (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp
                                           hs-state)
                                          (subseq cert-payload (+ scan 7)
                                                  (+ scan 4 el)))))
                                (incf scan (+ 4 el))))
                     (setf pos exts-end))
                   (push (cl-ssl.x509:parse-certificate der) certs)))
        (setf certs (nreverse certs))
        (when certs
          (let ((leaf (first certs)))
            (setf (cl-ssl.handshake::handshake-state-server-certificate hs-state) leaf)
            (when (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)
              (setf (tls-context-peer-ocsp-response ctx)
                    (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)))
            ;; Hostname verification
            (when (cl-ssl.handshake::handshake-state-hostname hs-state)
              (unless (cl-ssl.x509:verify-hostname
                       leaf
                       (cl-ssl.handshake::handshake-state-hostname hs-state))
                (error "Certificate hostname verification failed for ~A"
                       (cl-ssl.handshake::handshake-state-hostname hs-state))))
            ;; Chain verification if requested
            (when (eq (tls-context-verify-mode ctx) :peer)
              (let ((ca-store (tls-context-ca-certificates ctx)))
                (unless ca-store
                  (error "No CA certificates loaded for verification"))
                (cl-ssl.x509:verify-certificate-chain certs ca-store :verify-hostname nil)))
            ;; Extract public key
            (let* ((pub-info (cl-ssl.x509:x509-certificate-public-key leaf))
                   (key-bytes (if (listp pub-info) (getf pub-info :key-bytes) pub-info)))
              (setf (cl-ssl.handshake::handshake-state-server-key-pub hs-state)
                    (if (eq (cl-ssl.x509:public-key-type pub-info) :rsa)
                        (cl-ssl.x509:parse-rsa-public-key key-bytes)
                        key-bytes)))))))))

;;; Utility functions

(defun send-record (stream data &key (content-type 22) (version #x0303))
  "Wrap DATA in a TLS record and send to STREAM. CONTENT-TYPE defaults to
handshake (22). VERSION defaults to TLS 1.2 but should be overridden with the
negotiated version."
  (let ((record-bytes (cl-ssl.record::encode-record
                        (cl-ssl.record::make-tls-record
                         :content-type content-type
                         :version version
                         :length (length data)
                         :payload data))))
    (write-sequence record-bytes stream)
    (force-output stream)))

(defun select-cipher-suite (client-suites server-suites)
  "Select common cipher suite."
  (let ((client-list (parse-cipher-suites client-suites)))
    (dolist (suite server-suites)
      (when (member suite client-list)
        (return suite)))))

(defun parse-cipher-suites (bytes)
  "Parse cipher suite list from bytes."
  (let ((suites nil))
    (loop for i from 0 below (length bytes) by 2
          do (let ((suite (logior (ash (aref bytes i) 8)
                                  (aref bytes (1+ i)))))
               (push suite suites)))
    (nreverse suites)))

(defun ecdhe-cipher-suite-p (suite)
  "Check if cipher suite uses ECDHE."
  (member suite (list cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-cbc-sha+
                      cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-256-cbc-sha+
                      cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-cbc-sha256+
                      cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+
                      cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-256-gcm-sha384+
                      cl-ssl.handshake::+tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+
                      cl-ssl.handshake::+tls-ecdhe-ecdsa-with-aes-256-gcm-sha384+)))

(defun rsa-cipher-suite-p (suite)
  "Check if cipher suite uses RSA key exchange (not ECDHE)."
  (member suite (list cl-ssl.handshake::+tls-rsa-with-aes-128-cbc-sha+
                      cl-ssl.handshake::+tls-rsa-with-aes-256-cbc-sha+
                      cl-ssl.handshake::+tls-rsa-with-aes-128-cbc-sha256+
                      cl-ssl.handshake::+tls-rsa-with-aes-128-gcm-sha256+
                      cl-ssl.handshake::+tls-rsa-with-aes-256-gcm-sha384+)))

(defun tls13-app-write-keys (hs-state)
  "Return (values key iv) for application data writes based on role."
  (if (cl-ssl.handshake::handshake-state-tls13-is-server hs-state)
      (values (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state)
              (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state))
      (values (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state)
              (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state))))

(defun tls13-app-read-keys (hs-state)
  "Return (values key iv) for application data reads based on role."
  (if (cl-ssl.handshake::handshake-state-tls13-is-server hs-state)
      (values (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state)
              (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state))
      (values (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state)
              (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state))))

(defconstant +tls-max-record-payload+ 16384)

(defun tls-encrypt (ctx data &key (start 0) (end (length data)))
  "Encrypt and send DATA[START:END] as application-data records, splitting
into multiple records if needed. Slicing uses offsets; no per-record
SUBSEQ copy of the payload is made."
  (loop for off from start below end by +tls-max-record-payload+
        do (%tls-send-record ctx cl-ssl.record::+content-application-data+
                             data
                             :data-start off
                             :data-len (min +tls-max-record-payload+
                                            (- end off))))
  (- end start))

(defun tls-send-application-data (ctx data &key (start 0) (end (length data)))
  "Encrypt and send DATA over the TLS connection in CTX."
  (tls-encrypt ctx data :start start :end end))

(defun %tls13-send-gcm-record (ctx content-type data data-start data-len
                                key iv seq-num aead)
  "GCM fast path: encrypt into crypto-buffer with reserved header offset,
then single write-sequence."
  (let* ((wb (or (and (tls-context-crypto-buffer ctx)
                      (>= (length (tls-context-crypto-buffer ctx)) (+ data-len 38))
                      (tls-context-crypto-buffer ctx))
                 (setf (tls-context-crypto-buffer ctx)
                       (make-array (+ data-len 38)
                                   :element-type '(unsigned-byte 8)))))
         (total (cl-ssl.crypto:tls13-record-encrypt
                 key iv seq-num content-type data aead
                 :work-buffer wb :data-start data-start
                 :data-len data-len :work-offset 5)))
    (setf (aref wb 0) cl-ssl.record::+content-application-data+
          (aref wb 1) #x03 (aref wb 2) #x03
          (aref wb 3) (ash (- total 5) -8)
          (aref wb 4) (logand (- total 5) #xFF))
    (write-sequence wb (tls-context-stream ctx) :end total)
    (force-output (tls-context-stream ctx))))

(defun %tls13-send-generic-aead-record (ctx content-type data data-start data-len
                                          key iv seq-num aead)
  "Generic AEAD path for non-GCM ciphers such as ChaCha20-Poly1305."
  (let* ((encrypted (cl-ssl.crypto:tls13-record-encrypt
                     key iv seq-num content-type data aead
                     :data-start data-start :data-len data-len))
         (need (+ (length encrypted) 5))
         (buf (or (and (tls-context-record-buffer ctx)
                       (>= (length (tls-context-record-buffer ctx)) need)
                       (tls-context-record-buffer ctx))
                  (setf (tls-context-record-buffer ctx)
                        (make-array need :element-type '(unsigned-byte 8))))))
    (setf (aref buf 0) cl-ssl.record::+content-application-data+
          (aref buf 1) #x03 (aref buf 2) #x03
          (aref buf 3) (ash (length encrypted) -8)
          (aref buf 4) (logand (length encrypted) #xFF))
    (replace buf encrypted :start1 5)
    (write-sequence buf (tls-context-stream ctx))
    (force-output (tls-context-stream ctx))))

(defun %tls-send-record (ctx content-type data &key (data-start 0) data-len)
  (let ((data-len (or data-len (- (length data) data-start))))
  (let ((hs-state (tls-context-handshake-state ctx)))
    (if (= (or (cl-ssl.handshake::handshake-state-version hs-state) #x0303) #x0304)
        ;; TLS 1.3 path
        (let ((write-state (tls-context-write-state ctx)))
          (when write-state
            (multiple-value-bind (key iv)
                (tls13-app-write-keys hs-state)
              (let* ((seq-num (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state))
                     (aead (tls13-suite-aead
                            (cl-ssl.handshake::handshake-state-cipher-suite hs-state))))
                (incf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state))
                (if (member aead '(:aes-128-gcm :aes-256-gcm))
                    (%tls13-send-gcm-record ctx content-type data data-start data-len key iv seq-num aead)
                    (%tls13-send-generic-aead-record ctx content-type data data-start data-len key iv seq-num aead))))))
        ;; TLS 1.2 and earlier
        (let ((write-state (tls-context-write-state ctx)))
          (if write-state
              (let* ((version (cl-ssl.handshake::handshake-state-version hs-state))
                     (slice (if (or (> data-start 0)
                                    (/= (+ data-start data-len) (length data)))
                                (subseq data data-start (+ data-start data-len))
                                data))
                     (encrypted (cl-ssl.crypto:record-encrypt
                                 (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                                 write-state
                                 content-type
                                 slice
                                 version)))
                (send-record (tls-context-stream ctx) encrypted
                             :content-type cl-ssl.record::+content-application-data+
                             :version version))
              (send-record (tls-context-stream ctx) data
                           :content-type cl-ssl.record::+content-application-data+)))))))

(defun tls-decrypt (ctx record)
  "Decrypt received record. Returns plaintext bytes or NIL for non-data records."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (if (= (or (cl-ssl.handshake::handshake-state-version hs-state) #x0303) #x0304)
        ;; TLS 1.3 path
        (let ((read-state (tls-context-read-state ctx)))
          (when read-state
            (multiple-value-bind (key iv)
                (tls13-app-read-keys hs-state)
              (let ((seq-num (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state)))
                (multiple-value-bind (ct plaintext)
                    (cl-ssl.crypto:tls13-record-decrypt
                     key iv seq-num
                     (cl-ssl.record::tls-record-payload record)
                     (tls13-suite-aead
                      (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
                  (declare (ignore ct))
                  (when plaintext
                    (incf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state))
                    plaintext))))))
        ;; TLS 1.2 and earlier
        (let ((read-state (tls-context-read-state ctx)))
          (if read-state
              (let* ((version (cl-ssl.handshake::handshake-state-version hs-state)))
                (cl-ssl.crypto:record-decrypt
                 (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                 read-state
                 (cl-ssl.record::tls-record-content-type record)
                 (cl-ssl.record::tls-record-payload record)
                 version))
              (cl-ssl.record::tls-record-payload record))))))

(defun tls-close (ctx)
  "Close TLS connection by sending close_notify alert."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (version (if hs-state
                      (cl-ssl.handshake::handshake-state-version hs-state)
                      #x0303))
         (alert (vector #x01 #x00)))  ; warning + close_notify
    (cond
      ;; TLS 1.3: alert must be encrypted with application traffic keys
      ((and hs-state (= version #x0304)
            (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret hs-state))
       (multiple-value-bind (key iv)
           (tls13-app-write-keys hs-state)
         (when key
           (let* ((seq-num (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state))
                  (encrypted (cl-ssl.crypto:tls13-record-encrypt
                              key iv seq-num
                              cl-ssl.record::+content-alert+
                              alert
                              (tls13-suite-aead
                               (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))))
             (incf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state))
             (send-record (tls-context-stream ctx) encrypted
                          :content-type cl-ssl.record::+content-application-data+
                          :version #x0303)))))
      ;; Plaintext close for pre-TLS 1.3 or unencrypted state
      (t
       (send-record (tls-context-stream ctx) alert
                    :content-type cl-ssl.record::+content-alert+
                    :version version)))))

(defun tls-get-alpn (ctx)
  "Get negotiated ALPN protocol."
  (tls-context-negotiated-alpn ctx))

;;; KeyUpdate (RFC 8446 Section 4.6.3)

(defun tls13-send-key-update (ctx &key request-update)
  "Send a KeyUpdate message and switch write keys (RFC 8446 Section 4.6.3)."
  (let ((hs-state (tls-context-handshake-state ctx))
        (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
        (key-len (if (= (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                         #x1303)
                     32
                     (ecase hash-type (:sha256 16) (:sha384 32))))
        (is-server (cl-ssl.handshake::handshake-state-tls13-is-server hs-state)))
    ;; Send under CURRENT keys
    (tls13-send-record
     (tls-context-stream ctx) hs-state cl-ssl.record::+content-handshake+
     (cl-ssl.handshake::encode-key-update
      (if request-update 1 0))
     :application)
    ;; Rotate WRITE keys: new_secret = HKDF-Expand(old_secret, "tls13 upd"||00, len)
    (let* ((old-secret (if is-server
                           (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret hs-state)
                           (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret hs-state)))
           (label (flexi-streams:string-to-octets "tls13 upd" :external-format :ascii))
           (info (concatenate '(vector (unsigned-byte 8))
                              (vector 0 0) ;; length placeholder filled by expand-label
                              label
                              #(0)))
           (new-key-iv (cl-ssl.crypto:hkdf-expand
                        old-secret info (+ key-len 12))))
      (let ((new-key (subseq new-key-iv 0 key-len))
            (new-iv (subseq new-key-iv key-len (+ key-len 12))))
        (if is-server
            (setf (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state) new-key
                  (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state) new-iv)
            (setf (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state) new-key
                  (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state) new-iv))
        (setf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state) 0)))))

(defun tls13-recv-key-update (ctx)
  "Read a KeyUpdate from the peer, rotate read keys.
Returns :requested if we should also send our own KeyUpdate, or :not-sent."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (key-len (if (= (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                          #x1303)
                      32
                      (ecase hash-type (:sha256 16) (:sha384 32))))
        (is-server (cl-ssl.handshake::handshake-state-tls13-is-server hs-state)))
    (multiple-value-bind (rkey riv)
        (if is-server
            (values (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state))
            (values (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state)))
      (let ((seq-num (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state)))
        (multiple-value-bind (ct plaintext)
            (cl-ssl.crypto:tls13-record-decrypt
             rkey riv seq-num
             (cl-ssl.record::tls-record-payload
              (or (cl-ssl.record::decode-record (tls-context-stream ctx))
                  (error "No record for KeyUpdate")))
             hash-type)
          (when (and (= ct cl-ssl.record::+content-handshake+)
                     (= (aref plaintext 0) cl-ssl.handshake::+handshake-key-update+))
            ;; Rotate READ keys
            (let* ((old-secret (if is-server
                                   (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret hs-state)
                                   (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret hs-state)))
                   (label (flexi-streams:string-to-octets "tls13 upd" :external-format :ascii))
                   (new-key-iv (cl-ssl.crypto:hkdf-expand
                                old-secret
                                (concatenate '(vector (unsigned-byte 8))
                                             (vector 0 0) label #(0))
                                (+ key-len 12))))
              (let ((new-key (subseq new-key-iv 0 key-len))
                    (new-iv (subseq new-key-iv key-len (+ key-len 12))))
                (if is-server
                    (setf (cl-ssl.handshake::handshake-state-tls13-client-app-key hs-state) new-key
                          (cl-ssl.handshake::handshake-state-tls13-client-app-iv hs-state) new-iv)
                    (setf (cl-ssl.handshake::handshake-state-tls13-server-app-key hs-state) new-key
                          (cl-ssl.handshake::handshake-state-tls13-server-app-iv hs-state) new-iv))
                (setf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state) 0)
                (cl-ssl.handshake::decode-key-update (subseq plaintext 4))))))))))


;;; TLS 1.2 Session Resumption via Session IDs (RFC 5246 Section F.1.4)

(defun tls12-store-session (ctx)
  "After a successful TLS 1.2 handshake, store the session parameters
(master secret, cipher suite) keyed by the negotiated session ID."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (ms (cl-ssl.handshake::handshake-state-master-secret hs-state))
         (suite (cl-ssl.handshake::handshake-state-cipher-suite hs-state))
         (version (cl-ssl.handshake::handshake-state-version hs-state))
         (cache (tls-context-session-cache ctx)))
    (when (and ms cache)
      (let ((sid (cl-ssl.handshake::handshake-state-session-id hs-state)))
        (when (and sid (> (length sid) 0))
          (bordeaux-threads:with-lock-held
              ((tls-context-session-cache-lock ctx))
            (setf (gethash (bytes->hex-string sid) cache)
                  (list :master-secret ms :cipher-suite suite :version version))))))))

(defun tls12-lookup-session (ctx session-id-hex)
  "Look up cached TLS 1.2 session parameters by hex-encoded session ID.
Returns plist with :master-secret, :cipher-suite, :version or NIL."
  (let ((cache (tls-context-session-cache ctx)))
    (when cache (gethash session-id-hex cache))))


;;; Stream-level application data API.
;;; These work on any binary stream; the TLS context provides encryption.

(defun tls-negotiated-version (ctx)
  "Return the negotiated TLS version as a keyword, or NIL if not yet established."
  (let ((v (cl-ssl.handshake::handshake-state-version
            (tls-context-handshake-state ctx))))
    (case v
      (#x0304 :tls-1.3)
      (#x0303 :tls-1.2)
      (#x0302 :tls-1.1)
      (#x0301 :tls-1.0)
      (otherwise nil))))

(defun tls-negotiated-cipher-suite (ctx)
  "Return the negotiated cipher suite value, or NIL."
  (cl-ssl.handshake::handshake-state-cipher-suite
   (tls-context-handshake-state ctx)))

(defun tls-receive-application-data (ctx &optional (max-size 16384))
  "Read one TLS record from the connection, decrypt it, and return
the plaintext. Returns NIL on clean close or alert."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (version (if hs-state
                      (cl-ssl.handshake::handshake-state-version hs-state)
                      #x0303))
         (record (cl-ssl.record::decode-record (tls-context-stream ctx))))
    (unless record (return-from tls-receive-application-data nil))
    (let ((ct (cl-ssl.record::tls-record-content-type record)))
      (cond
        ;; Application data: decrypt and return
        ((= ct cl-ssl.record::+content-application-data+)
         (let ((plain (tls-decrypt ctx record)))
           (unless plain
             (error "TLS record decryption failed"))
           plain))
        ;; Alert: report and return NIL
        ((= ct cl-ssl.record::+content-alert+)
         (let ((payload (cl-ssl.record::tls-record-payload record)))
           (when (and payload (>= (length payload) 2))
             (error "TLS alert: level=~A description=~A"
                    (aref payload 0) (aref payload 1)))))
        ;; Handshake during data phase (e.g., KeyUpdate, NST): skip and recurse
        ((= ct cl-ssl.record::+content-handshake+)
         (tls-receive-application-data ctx max-size))
        ;; Unknown: skip
        (t nil)))))
