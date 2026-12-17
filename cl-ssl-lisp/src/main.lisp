(in-package #:cl-ssl)

(defconstant +tls-max-record-size+ 16384)
;; RFC 9849 Section 11.2.
(defconstant +alert-ech-required+ 121)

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

(defun derive-keys (hs-state cipher-suite pre-master-secret ctx &optional (version #x0303))
  "Compute master secret and derive cipher states.
CTX may be NIL for transcript-only derivation. States are assigned per role:
the client writes with client_write keys; the server with server_write keys."
  (let* ((master-secret (cl-ssl.crypto:compute-master-secret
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

(defun read-handshake-record-plaintext (stream hs-state ctx version label)
  "Read one record and, when the read side already has keys, decrypt it as a
handshake record. Returns the full handshake message, header included, which
is what the transcript needs."
  (let* ((record (cl-ssl.record::decode-record stream))
         (raw-payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read ~A" label))
    (if (tls-context-read-state ctx)
        ;; After the peer's ChangeCipherSpec the payload arrives encrypted
        (or (cl-ssl.crypto:record-decrypt
             (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
             (tls-context-read-state ctx)
             cl-ssl.record::+content-handshake+
             raw-payload
             version)
            (error "Failed to decrypt ~A" label))
        raw-payload)))

(defun verify-finished-message (stream hs-state ctx master-secret label &optional (version #x0303))
  "Read Finished record, decrypt if needed, verify against expected verify data.
Expected data covers the transcript NOT including this Finished; after a
successful check the Finished is appended so the responder's own Finished
(whose transcript includes the peer's) is computed correctly."
  (let* ((payload (read-handshake-record-plaintext stream hs-state ctx version label))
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
    (cl-ssl.handshake:append-handshake-message hs-state payload)))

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

(defun read-client-changespec (stream)
  "Read the peer's ChangeCipherSpec, which is RFC 5246 7.1: the moment the keys
sent in the ServerKeyExchange start to protect what comes next. It is a message
of its own and is read as one, because a step that has read it must not read it
again when the Finished has not arrived yet."
  (let ((ccs (cl-ssl.record::decode-record stream)))
    (unless ccs (error "Failed to read ChangeCipherSpec"))
    (unless (= (cl-ssl.record::tls-record-content-type ccs)
               cl-ssl.record::+content-change-cipher-spec+)
      (error "Expected ChangeCipherSpec"))
    ccs))

(defun client-pre-master-secret (hs-state cipher-suite cke-payload)
  "The pre-master secret the peer's key exchange gives us.
For RSA: cke-payload is the raw ClientKeyExchange body.
For ECDHE: cke-payload is the ECDH public key bytes."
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
        (cl-ssl.handshake:handshake-state-private-key hs-state)
        pub-key :secp256r1)))
    (t (error "Unknown cipher suite type for key exchange"))))

(defun read-client-finished (stream hs-state ctx cipher-suite cke-payload version)
  "Derive the keys from the peer's key exchange and verify its Finished, which is
everything after the ChangeCipherSpec."
  (let ((pre-master-secret (client-pre-master-secret hs-state cipher-suite cke-payload)))
    (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state) pre-master-secret)
    (let ((master-secret (derive-keys hs-state cipher-suite pre-master-secret ctx version)))
      (verify-finished-message stream hs-state ctx master-secret
                               "client finished" version))))

(defun read-client-changespec-and-finished (stream hs-state ctx cipher-suite cke-payload
                                           &optional (version #x0303))
  "Read client ChangeCipherSpec and Finished, derive keys, verify."
  (read-client-changespec stream)
  (read-client-finished stream hs-state ctx cipher-suite cke-payload version))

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

(defun parse-tls12-certificate-chain (cert-der)
  "Parse a TLS 1.2 certificate_list, PEM or DER per entry, leaf first.
A TLS 1.2 chain has no per-certificate extensions, so each entry is just a
24-bit length and the certificate itself."
  (let ((certs nil)
        (pos 0))
    (loop while (< pos (length cert-der)) do
      (let* ((cert-len (cl-ssl.handshake::%be24 cert-der pos))
             (single-cert (subseq cert-der (+ pos 3) (+ pos 3 cert-len))))
        (incf pos (+ 3 cert-len))
        (let* ((der (handler-case (cl-ssl.x509:pem-decode single-cert)
                      (error () single-cert)))
               (parsed (cl-ssl.x509:parse-certificate der)))
          (when parsed (push parsed certs)))))
    (nreverse certs)))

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
             (chain-len (cl-ssl.handshake::%be24 body 0))
             (cert-der (subseq body 3 (+ 3 chain-len))))
        (cl-ssl.handshake:append-handshake-message hs-state payload)
        (let ((certs (parse-tls12-certificate-chain cert-der)))
          (when certs
            (let ((leaf (first certs))
                  (hostname (cl-ssl.handshake::handshake-state-hostname hs-state)))
              (setf (cl-ssl.handshake::handshake-state-server-certificate hs-state)
                    leaf)
              (when (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)
                (setf (tls-context-peer-ocsp-response ctx)
                      (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)))
              (when (and hostname
                         (member (tls-context-verify-mode ctx)
                                 '(:peer :fail-if-no-peer-cert)))
                (unless (cl-ssl.x509:verify-hostname leaf hostname)
                  (error "Certificate hostname verification failed for ~A"
                         hostname)))
              (tls13-verify-peer-chain certs ctx hostname)
              (setf (cl-ssl.handshake::handshake-state-server-key-pub hs-state)
                    (tls13-certificate-key-bytes leaf)))))))))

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
  (let* ((verify-data (cl-ssl.crypto:compute-verify-data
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

(defun client-hello-payload (stream)
  "Read one record and check it carries a ClientHello.
Returns (values full-payload body): FULL-PAYLOAD includes the 4-byte handshake
header, which the transcript needs, and BODY is the ClientHello proper."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read ClientHello"))
    (unless (= (cl-ssl.record::tls-record-content-type record) cl-ssl.record::+content-handshake+)
      (error "Expected handshake record"))
    (unless (= (aref payload 0) cl-ssl.handshake::+handshake-client-hello+)
      (error "Expected ClientHello"))
    (values payload (subseq payload 4))))

(defun client-hello-note-extensions (hs-state client-hello)
  "Copy what we need out of the parsed extensions: the status_request flag,
which decides whether we staple an OCSP response."
  (let ((exts (getf client-hello :extensions)))
    (when exts
      (setf (cl-ssl.handshake::handshake-state-tls13-client-status-request hs-state)
            (and (getf exts :status-request) t)))))

(defun client-hello-select-version (ctx hs-state client-hello)
  "Negotiate the version, echo the session id, and for TLS 1.3 pick the
key-share group we have in common, preferring X25519MLKEM768, then x25519,
then secp256r1."
  (let* ((client-version (getf client-hello :version))
         (supported-versions (getf client-hello :supported-versions))
         (negotiated-version
           (%negotiate-tls-version ctx client-version supported-versions)))
    (unless negotiated-version
      (error "No common TLS version (client max: #x~4,'0X)" client-version))
    (setf (cl-ssl.handshake::handshake-state-version hs-state) negotiated-version)
    ;; RFC 8446 requires the ServerHello to echo the session id
    (setf (cl-ssl.handshake::handshake-state-session-id hs-state)
          (getf client-hello :session-id))
    (when (= negotiated-version #x0304)
      (let ((shares (or (getf client-hello :key-shares)
                        (list (getf client-hello :key-share)))))
        (let ((ks (loop for group in (list cl-ssl.handshake::+group-x25519mlkem768+
                                           cl-ssl.handshake::+group-x25519+
                                           cl-ssl.handshake::+group-secp256r1+)
                        when (assoc group shares :test #'=)
                          return it)))
          (unless ks
            (error "No mutually supported key exchange group"))
          (setf (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)
                (cdr ks))
          (setf (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
                (car ks)))))))

(defun tls13-psk-binder-matches-p (psk hash-type prefix binder)
  "Check a client's PSK binder over the partial ClientHello PREFIX.
The PSK is the only secret available before the handshake keys exist, so the
binder comes from the early secret and the resumption binder key (RFC 8446
4.2.11.2)."
  (let* ((hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-len :element-type '(unsigned-byte 8)
                            :initial-element 0))
         (early-secret (cl-ssl.crypto:tls13-extract-secret zeros psk hash-type)))
    (equalp (cl-ssl.crypto:tls13-compute-binder early-secret prefix hash-type)
            binder)))

(defun tls13-binder-transcript-prefix (payload binder-len)
  "The transcript prefix a PSK binder covers: the ClientHello up to but not
including the binders field. PAYLOAD is the whole handshake message, header
included, so what comes off the end is the binders length, the binder length
prefix and the binder value: three bytes and the binder. Dropping only the
binder left those three in the hash, which is why no resumption offer was
ever accepted."
  (subseq payload 0 (- (length payload) binder-len 3)))

(defun tls13-psk-offer-age-ok-p (entry identities)
  "T when the offer's obfuscated age fits the ticket's lifetime.

RFC 8446 4.2.11: the client reports how long it held the ticket, obfuscated
by age_add; the server deobfuscates and checks against the lifetime it
issued. An age past the lifetime means the ticket expired in flight.

Anything missing is declined rather than assumed good: the client always
encodes both halves, so an entry without them cannot be one this handshake
issued, and judging it would mean trusting an unknown ticket. The reported
age is covered by the binder, so a forged one never reaches here - it fails
the handshake instead. Declining is not failing: the handshake continues
full."
  (let ((lifetime (getf entry :lifetime))
        (age-add (getf entry :age-add))
        (obfuscated (cdar identities)))
    (and (integerp lifetime)
         (plusp lifetime)
         (let ((add (cl-ssl.handshake::%octets->uint32 age-add))
               (obf (cl-ssl.handshake::%octets->uint32 obfuscated)))
           (and add obf
                (< (mod (- obf add) (ash 1 32)) (* lifetime 1000)))))))

(defun %tls13-burn-ticket (ctx ticket)
  "Spend TICKET in CTX's cache once an offer naming it has been accepted, when
the context is in single-use mode. The PSK lives in the ticket the client
already holds, so burning it cannot revoke the copy in flight - it only stops
the same ticket being replayed at us again. Returns nothing."
  (when (tls-context-single-use-tickets ctx)
    (bordeaux-threads:with-lock-held ((tls-context-session-cache-lock ctx))
      (remhash (bytes->hex-string ticket) (tls-context-session-cache ctx)))))

(defun tls13-accept-psk-offer (ctx hs-state client-hello payload)
  "Check a pre_shared_key offer against the session cache. On success record
the PSK in HS-STATE and return the cached session's cipher suite, which
RFC 8446 4.2.11 requires us to resume with. Returns NIL if there is no offer,
no matching ticket, an expired ticket, an out-of-lifetime age, or the binder
does not check out - and a NIL is a full handshake, not a failure."
  (let ((psk-offer (getf client-hello :pre-shared-key)))
    (when psk-offer
      (let* ((identities (getf psk-offer :identities))
             (binders (getf psk-offer :binders))
             (ticket (and identities (caar identities)))
             (cache (tls-context-session-cache ctx))
             (entry (and cache ticket
                         (gethash (bytes->hex-string ticket) cache))))
        (when (and entry binders (getf entry :psk)
                   (tls13-session-entry-valid-p entry)
                   (tls13-psk-offer-age-ok-p entry identities))
          ;; The binder was computed with the hash of the session being
          ;; resumed, not of whatever suite this handshake just picked, so the
          ;; hash has to come from the cached suite. Using the new one makes
          ;; every resumption fail whenever the two hashes differ.
          (let* ((cached-suite (getf entry :cipher-suite))
                 (hash-type
                   (if cached-suite
                       (tls13-suite-hash-type cached-suite)
                       (cl-ssl.handshake::handshake-state-tls13-hash-type
                        hs-state)))
                 (psk (getf entry :psk))
                 (prefix (tls13-binder-transcript-prefix
                          payload (length (first binders)))))
            (when (tls13-psk-binder-matches-p psk hash-type prefix
                                             (first binders))
              (setf (cl-ssl.handshake::handshake-state-tls13-psk hs-state) psk)
              (%tls13-burn-ticket ctx ticket)
              ;; 0-RTT is allowed only for an unused ticket whose
              ;; NewSessionTicket carried a non-zero limit.
              (when (and (getf client-hello :early-data)
                         (plusp (or (getf entry :max-early-data) 0))
                         (not (getf entry :early-data-used)))
                (setf (cl-ssl.handshake::handshake-state-tls13-early-data-accepted
                       hs-state)
                      t
                      (cl-ssl.handshake::handshake-state-tls13-early-data-max
                       hs-state)
                      (getf entry :max-early-data)
                      (tls-context-early-data-status ctx) 2)
                (bordeaux-threads:with-lock-held
                    ((tls-context-session-cache-lock ctx))
                  (setf (getf entry :early-data-used) t)
                  (setf (gethash (bytes->hex-string ticket) cache) entry)))
              (when (and (getf client-hello :early-data)
                         (not (cl-ssl.handshake::handshake-state-tls13-early-data-accepted
                               hs-state)))
                (setf (cl-ssl.handshake::handshake-state-tls13-early-data-skip
                       hs-state)
                      t))
              cached-suite)))))))

(defun read-client-hello (stream hs-state ctx)
  "Read and process ClientHello. Returns cipher-suite and client-hello plist."
  (multiple-value-bind (payload ch-payload) (client-hello-payload stream)
    (accept-client-hello hs-state ctx payload ch-payload)))

(defun tls-server-ech-suite-advertised-p (key-config suite)
  (member suite
          (cl-ssl.ech:ech-hpke-key-config-cipher-suites key-config)
          :test (lambda (a b)
                  (and (= (cl-ssl.ech:ech-hpke-cipher-suite-kdf-id a)
                          (cl-ssl.ech:ech-hpke-cipher-suite-kdf-id b))
                       (= (cl-ssl.ech:ech-hpke-cipher-suite-aead-id a)
                          (cl-ssl.ech:ech-hpke-cipher-suite-aead-id b))))))

(defun tls-server-decrypt-ech (ctx client-hello ch-payload)
  "Try to decrypt a ClientHelloOuter.  Returns a plist with :BODY, :PAYLOAD,
:CONTEXT and :CONFIG when a configured ECH key opens it, or NIL."
  (let ((outer (getf client-hello :ech-outer)))
    (when (and outer (tls-context-ech-server-configs ctx))
      (let* ((payload (getf outer :payload))
             (offset (getf outer :payload-offset))
             (client-suite (getf outer :cipher-suite))
             (aad (copy-seq ch-payload)))
        (fill aad 0 :start offset :end (+ offset (length payload)))
        (dolist (entry (tls-context-ech-server-configs ctx))
          (let* ((config (getf entry :config))
                 (private-key (getf entry :private-key))
                 (key-config
                   (cl-ssl.ech:ech-config-contents-key-config
                    (cl-ssl.ech:ech-config-contents config))))
            (when (and (= (cl-ssl.ech:ech-hpke-key-config-kem-id key-config)
                          cl-ssl.ech:+hpke-kem-x25519-sha256+)
                       (tls-server-ech-suite-advertised-p key-config client-suite))
              (let ((hpke
                      (ignore-errors
                        (cl-ssl.ech:hpke-setup-base-r
                         (getf outer :enc)
                         private-key
                         (cl-ssl.ech:ech-config-info config)
                         :kdf-id
                         (cl-ssl.ech:ech-hpke-cipher-suite-kdf-id client-suite)
                         :aead-id
                         (cl-ssl.ech:ech-hpke-cipher-suite-aead-id
                          client-suite)))))
                (when hpke
                  (let ((plain (ignore-errors
                                 (cl-ssl.ech:hpke-open hpke aad payload))))
                    (when plain
                      (let ((body
                              (ignore-errors
                                (cl-ssl.handshake::reconstruct-ech-client-hello-inner
                                 ch-payload plain))))
                        (when body
                          (let ((inner
                                  (cl-ssl.handshake::decode-client-hello body)))
                            (when (member #x0304
                                          (getf inner :supported-versions))
                              (return-from tls-server-decrypt-ech
                                (list :body body
                                      :payload
                                      (cl-ssl.handshake::encode-handshake
                                       cl-ssl.handshake::+handshake-client-hello+
                                       body)
                                      :context hpke
                                      :config config)))))))))))))))))

(defun accept-client-hello (hs-state ctx payload ch-payload)
  "Take a whole ClientHello, PAYLOAD with its handshake header and CH-PAYLOAD
without one, and settle the handshake on it: transcript, random, extensions,
version, cipher suite, any resumption offer, and ALPN. Returns the cipher suite
and the decoded hello, and is the part of READ-CLIENT-HELLO that does not read,
so a caller that assembles the hello itself can use it too."
  ;; A server context may serve more than one connection; ECH state from the
  ;; previous ClientHello must not leak into this one.
  (setf (tls-context-ech-status ctx) +tls-ech-status-not-configured+
        (tls-context-ech-retry-config-list ctx) nil
        (tls-context-early-data-received ctx) nil
        (tls-context-early-data-status ctx) 0
        (cl-ssl.handshake::handshake-state-ech-config hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-hpke-context hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-inner-message hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-inner-random hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-offered-p hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-retry-configs hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-accepted hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-hrr-confirmation hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-public-name hs-state) nil)
  (let ((client-hello (cl-ssl.handshake::decode-client-hello ch-payload)))
    (let ((ech (tls-server-decrypt-ech ctx client-hello ch-payload)))
      (if ech
          (progn
            (setf payload (getf ech :payload)
                  ch-payload (getf ech :body)
                  client-hello (cl-ssl.handshake::decode-client-hello
                                ch-payload)
                  (cl-ssl.handshake::handshake-state-ech-config hs-state)
                  (getf ech :config)
                  (cl-ssl.handshake::handshake-state-ech-hpke-context hs-state)
                  (getf ech :context)
                  (cl-ssl.handshake::handshake-state-ech-inner-message hs-state)
                  (getf ech :payload)
                  (cl-ssl.handshake::handshake-state-ech-inner-random hs-state)
                  (subseq (getf ech :payload) 6 38)
                  (cl-ssl.handshake::handshake-state-ech-accepted hs-state) t
                  (cl-ssl.handshake::handshake-state-ech-offered-p hs-state) t
                  (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state)
                  nil
                  (tls-context-ech-status ctx) +tls-ech-status-success+
                  (cl-ssl.handshake::handshake-state-ech-public-name hs-state)
                  (cl-ssl.ech:ech-config-contents-public-name
                   (cl-ssl.ech:ech-config-contents (getf ech :config)))))
          (when (getf client-hello :ech-outer)
            (setf (cl-ssl.handshake::handshake-state-ech-offered-p hs-state) t
                  (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state)
                  t
                  (tls-context-ech-status ctx) +tls-ech-status-failed+)))
    (cl-ssl.handshake:append-handshake-message hs-state payload)
    ;; SNI is read from the ClientHello before the certificate is chosen.
    ;; The provider answers with the material for this name; a NIL answer
    ;; keeps whatever the listener loaded.
    (let ((name (getf client-hello :server-name)))
      (when (and name (tls-context-servername-provider ctx))
        (multiple-value-bind (cert key)
            (funcall (tls-context-servername-provider ctx) name)
          (when (and cert key)
            (tls-context-load-certificate ctx cert)
            (tls-context-load-private-key ctx key)))))
    (setf (cl-ssl.handshake::handshake-state-client-random hs-state)
          (getf client-hello :client-random))
    (client-hello-note-extensions hs-state client-hello)
    (client-hello-select-version ctx hs-state client-hello)
    ;; Filter the client's suites by the version we just agreed, since a
    ;; TLS 1.3 suite is not valid before 1.3 and vice versa.
    (let ((cipher-suite (%select-cipher-suite
                         ctx
                         (cl-ssl.handshake::handshake-state-version hs-state)
                         (getf client-hello :cipher-suites))))
      (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
            cipher-suite)
      (when (= (cl-ssl.handshake::handshake-state-version hs-state) #x0304)
        (setf (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
              (tls13-suite-hash-type cipher-suite))
        ;; A PSK offer pins us to the resumed session's suite, overriding
        ;; whatever we just picked.
        (let ((accepted (tls13-accept-psk-offer ctx hs-state client-hello
                                                payload)))
          (when accepted
            (setf cipher-suite accepted
                  (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                  accepted
                  (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
                  (tls13-suite-hash-type accepted)))))
      (let ((alpn (cl-ssl.handshake::negotiate-alpn
                   (getf client-hello :alpn)
                   (tls-context-alpn-protocols ctx))))
        (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state) alpn)
        (setf (tls-context-negotiated-alpn ctx) alpn))
      cipher-suite))))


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
                              (or (tls-context-certificate-chain ctx)
                                  (list (tls-context-certificate ctx))))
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

(defun server-hello-tls13-hrr-p (sh-data hs-state)
  "True if this ServerHello is a HelloRetryRequest.
That is either an explicit HRR key_share, which names a group and carries no
key, or a full ServerHello selecting a group we never sent a share for."
  (or (getf sh-data :hrr-group)
      (and (getf sh-data :key-share)
           (not (assoc (car (getf sh-data :key-share))
                       (cl-ssl.handshake::handshake-state-tls13-key-share-private
                        hs-state)
                       :test #'=)))))

(defun fragment-add (buffer bytes)
  "BUFFER followed by BYTES as a simple octet vector."
  (let* ((old-length (length buffer))
         (total (+ old-length (length bytes)))
         (out (make-array total :element-type '(unsigned-byte 8))))
    (replace out buffer)
    (replace out bytes :start1 old-length)
    out))

(defun server-hello-fragment-length (fragment)
  "The full handshake message length a partial fragment is waiting for, or NIL
before the 4-byte header is complete."
  (when (>= (length fragment) 4)
    (+ 4 (logior (ash (aref fragment 1) 16)
                 (ash (aref fragment 2) 8)
                 (aref fragment 3)))))

(defun read-server-hello-record (stream hs-state)
  "Read records until a complete ServerHello handshake message is assembled.
Returns the full handshake message, header included, since the transcript
needs it. Compatibility ChangeCipherSpec records are skipped.

Handshake messages do not have to arrive one per record: a peer may split one
after any byte, and public peers do. A record that carries only part of a
message is kept in the handshake state and joined to what comes next rather
than mistaken for the whole message."
  (let ((fragment (or (cl-ssl.handshake::handshake-state-handshake-fragment
                       hs-state)
                      #())))
    (loop
      (let ((need (server-hello-fragment-length fragment)))
        (when (and need (>= (length fragment) need))
          (setf (cl-ssl.handshake::handshake-state-handshake-fragment hs-state)
                nil)
          (return-from read-server-hello-record fragment)))
      (let ((record (cl-ssl.record::decode-record stream)))
        (unless record
          (error "Failed to read ServerHello"))
        (let ((content-type (cl-ssl.record::tls-record-content-type record)))
          (cond ((= content-type cl-ssl.record::+content-handshake+)
                 (setf fragment
                       (fragment-add
                        fragment
                        (cl-ssl.record::tls-record-payload record))
                       (cl-ssl.handshake::handshake-state-handshake-fragment
                        hs-state)
                       fragment))
                ((= content-type 21)
                 ;; an alert instead of the ServerHello: say which, the
                 ;; peer's reason is the only clue to what it refused
                 (let ((payload (cl-ssl.record::tls-record-payload record)))
                   (error "Expected ServerHello, got TLS alert ~A (level ~A)"
                          (if (>= (length payload) 2) (aref payload 1) "?")
                          (if (>= (length payload) 1) (aref payload 0) "?"))))
                ((/= content-type cl-ssl.record::+content-change-cipher-spec+)
                 (error "Expected ServerHello handshake record, got record ~A"
                        content-type))))))))

(defun read-server-hello-note-psk (sh-data hs-state)
  "Record whether the server selected our PSK, and drop the PSK if not: an
offer the server ignored means a full handshake, not a resumption."
  (if (getf sh-data :pre-shared-key-selected)
      (setf (cl-ssl.handshake::handshake-state-tls13-psk-accepted hs-state) t)
      (when (cl-ssl.handshake::handshake-state-tls13-psk hs-state)
        (setf (cl-ssl.handshake::handshake-state-tls13-psk hs-state) nil))))

(defun read-server-hello-note-key-share (sh-data hs-state)
  "Record the server key share and the group it selected, and flag a
HelloRetryRequest, which is the one ServerHello that carries no key."
  (when (server-hello-tls13-hrr-p sh-data hs-state)
    (when (getf sh-data :hrr-group)
      (setf (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
            (getf sh-data :hrr-group)))
    (setf (cl-ssl.handshake::handshake-state-tls13-hrr hs-state) t))
  (when (getf sh-data :key-share)
    (setf (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)
          (cdr (getf sh-data :key-share))
          (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
          (car (getf sh-data :key-share)))))

(defun %ech-extension-value-offset (server-hello-message)
  "Offset of the encrypted_client_hello extension value in a ServerHello
message, or NIL.  Used only to zero the HRR confirmation for the transcript."
  (let* ((pos (+ 4 2 32)))
    (when (> (+ pos 1) (length server-hello-message))
      (return-from %ech-extension-value-offset nil))
    (let* ((sid-len (aref server-hello-message pos))
           (ext-pos (+ pos 1 sid-len 2 1)))
      (when (< ext-pos (length server-hello-message))
        (let* ((ext-len (cl-ssl.handshake::%be16 server-hello-message ext-pos))
               (end (min (+ ext-pos 2 ext-len)
                         (length server-hello-message)))
               (p (+ ext-pos 2)))
          (loop while (< p end)
                do (when (> (+ p 4) end)
                     (return-from %ech-extension-value-offset nil))
                   (let ((type (cl-ssl.handshake::%be16
                                server-hello-message p))
                         (len (cl-ssl.handshake::%be16
                               server-hello-message (+ p 2))))
                     (when (= type
                              cl-ssl.handshake::+ext-encrypted-client-hello+)
                       (return-from %ech-extension-value-offset (+ p 4)))
                     (incf p (+ 4 len))))))))
  nil)

(defun %ech-transcript-hash (hs-state raw-payload modified-payload hash-type)
  "Hash the handshake transcript with its last message replaced by
MODIFIED-PAYLOAD.  RAW-PAYLOAD is what is currently at the end."
  (let* ((messages (cl-ssl.handshake::handshake-state-handshake-messages
                    hs-state))
         (total (length messages))
         (raw-length (length raw-payload)))
    (unless (and (>= total raw-length)
                 (equalp (subseq messages (- total raw-length)) raw-payload))
      (error "ECH: ServerHello is not the last transcript message"))
    (let ((transcript
            (concatenate '(vector (unsigned-byte 8))
                         (subseq messages 0 (- total raw-length))
                         modified-payload)))
      (ecase hash-type
        (:sha256 (cl-ssl.crypto:sha256 transcript))
        (:sha384 (cl-ssl.crypto:sha384 transcript))))))

(defun tls-client-ech-switch-to-outer (hs-state payload ctx)
  "Continue an ECH-rejected handshake with ClientHelloOuter.
RFC 9849 Section 6.1.6 makes the client authenticate the public name before
it may trust retry configurations.  The outer hello is already on the state;
replace the inner hello at the front of the transcript with it.  The final
transcript is recomputed when TLS 1.3 keys are derived, so the selected hash
is known by then."
  (declare (ignore payload))
  (let ((inner (cl-ssl.handshake::handshake-state-ech-inner-message hs-state))
        (outer (cl-ssl.handshake::handshake-state-ech-outer-message hs-state))
        (messages (cl-ssl.handshake::handshake-state-handshake-messages
                   hs-state)))
    (unless (and inner outer)
      (error "ECH: rejected without a saved ClientHelloOuter"))
    (unless (and (>= (length messages) (length inner))
                 (equalp (subseq messages 0 (length inner)) inner))
      (error "ECH: transcript does not start with ClientHelloInner"))
    (let* ((tail (subseq messages (length inner)))
           (rebuilt (make-array (+ (length outer) (length tail))
                                :element-type '(unsigned-byte 8)
                                :adjustable t
                                :fill-pointer (length outer))))
      (replace rebuilt outer)
      (loop for octet across tail
            do (vector-push-extend octet rebuilt))
      (setf (cl-ssl.handshake::handshake-state-handshake-messages hs-state)
            rebuilt
            ;; The outer hello has its own random; TLS 1.2 key derivation
            ;; reads it directly, and TLS 1.3 reads it through the transcript.
            (cl-ssl.handshake::handshake-state-client-random hs-state)
            (subseq outer 6 38)
            (cl-ssl.handshake::handshake-state-hostname hs-state)
            (cl-ssl.handshake::handshake-state-ech-public-name hs-state)
            (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state) t
            (cl-ssl.handshake::handshake-state-ech-accepted hs-state) nil
            (tls-context-ech-accepted ctx) nil
            (tls-context-ech-status ctx) +tls-ech-status-failed+)
      t)))

(defun tls-client-check-ech-server-hello (hs-state payload sh-data ctx)
  "Check RFC 9849 Section 7.2 acceptance for a final ServerHello."
  (when (and (cl-ssl.handshake::handshake-state-ech-config hs-state)
             (cl-ssl.handshake::handshake-state-ech-offered-p hs-state))
    (let* ((hash-type (tls13-suite-hash-type (getf sh-data :cipher-suite)))
           ;; ServerHello.random occupies bytes 6..37 of the handshake
           ;; message; the last eight are the accept confirmation.
           (modified (copy-seq payload)))
      (fill modified 0 :start 30 :end 38)
      (let* ((hash (%ech-transcript-hash hs-state payload modified hash-type))
             (expected (cl-ssl.ech:ech-accept-confirmation
                        (cl-ssl.handshake::handshake-state-ech-inner-random
                         hs-state)
                        hash hash-type))
             (actual (subseq (getf sh-data :server-random) 24 32)))
        (if (and (= (cl-ssl.handshake::handshake-state-version hs-state)
                    #x0304)
                 (cl-ssl.crypto::constant-time-equalp actual expected))
            (progn
              (setf (cl-ssl.handshake::handshake-state-ech-accepted hs-state) t
                    (tls-context-ech-accepted ctx) t
                    (tls-context-ech-status ctx) +tls-ech-status-success+)
              t)
            (if (cl-ssl.handshake::handshake-state-ech-accepted hs-state)
                ;; The HRR already confirmed acceptance; a final ServerHello
                ;; that does not confirm it is a protocol violation, not a
                ;; reason to fall back to ClientHelloOuter.
                (error "ECH: ServerHello did not confirm the accepted HRR")
                ;; Rejection is not an error yet: authenticate the public
                ;; name first, then report the retry configurations.  The
                ;; condition is signalled once the handshake has completed.
                (tls-client-ech-switch-to-outer hs-state payload ctx)))))))

(defun tls-client-ech-reject-hrr (hs-state payload ctx)
  "Continue with ClientHelloOuter after ECH was rejected in an HRR.
The first outer hello is already on the state; put it in the transcript and
build the second hello without ECH, because the client-facing server has
already said it will not decrypt the extension."
  (tls-client-ech-switch-to-outer hs-state payload ctx)
  (setf (cl-ssl.handshake::handshake-state-ech-config hs-state) nil
        (tls-context-ech-status ctx) +tls-ech-status-failed+)
  nil)

(defun tls-client-check-ech-hrr (hs-state payload sh-data ctx)
  "Check RFC 9849 Section 7.2.1 acceptance for a HelloRetryRequest."
  (when (and (cl-ssl.handshake::handshake-state-ech-config hs-state)
             (cl-ssl.handshake::handshake-state-ech-offered-p hs-state))
    (let ((confirmation (getf sh-data :ech-confirmation)))
      (cond
        ((null confirmation)
         ;; A rejecting client-facing server may omit the extension entirely.
         (tls-client-ech-reject-hrr hs-state payload ctx))
        ((/= (length confirmation) 8)
         ;; RFC 9849 Section 6.1.4: a malformed confirmation is fatal.
         (error "ECH: HelloRetryRequest confirmation is not eight bytes"))
        (t
         (let* ((offset (%ech-extension-value-offset payload))
                (hash-type
                  (tls13-suite-hash-type (getf sh-data :cipher-suite)))
                (modified (copy-seq payload)))
           (unless offset
             (error "ECH: HelloRetryRequest lacks the ECH extension"))
           (fill modified 0 :start offset :end (+ offset 8))
           (let* ((hash
                    (%ech-transcript-hash hs-state payload modified hash-type))
                  (expected (cl-ssl.ech:ech-hrr-accept-confirmation
                             (cl-ssl.handshake::handshake-state-ech-inner-random
                              hs-state)
                             hash hash-type)))
             (if (and (= (cl-ssl.handshake::handshake-state-version hs-state)
                         #x0304)
                      (cl-ssl.crypto::constant-time-equalp
                       confirmation expected))
                 (progn
                   (setf (cl-ssl.handshake::handshake-state-ech-accepted
                          hs-state)
                         t)
                   t)
                 (tls-client-ech-reject-hrr hs-state payload ctx)))))))))

(defun read-server-hello-for-client (stream hs-state ctx)
  "Read ServerHello, store cipher suite, server random, ALPN, negotiated version."
  (let ((payload (read-server-hello-record stream hs-state)))
    (cl-ssl.handshake:append-handshake-message hs-state payload)
    (let* ((sh-payload (subseq payload 4))
           (sh-data (cl-ssl.handshake::decode-server-hello sh-payload)))
      ;; The legacy_version field is only meaningful before TLS 1.3; from
      ;; 1.3 on, supported_versions carries the real version.
      (setf (cl-ssl.handshake::handshake-state-version hs-state)
            (or (getf sh-data :supported-version)
                (logior (ash (aref sh-payload 0) 8) (aref sh-payload 1)))
            (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
            (getf sh-data :cipher-suite)
            (cl-ssl.handshake::handshake-state-server-random hs-state)
            (getf sh-data :server-random))
      (read-server-hello-note-psk sh-data hs-state)
      (read-server-hello-note-key-share sh-data hs-state)
      (when (getf sh-data :alpn)
        (setf (tls-context-negotiated-alpn ctx) (getf sh-data :alpn)))
      ;; RFC 9849: a ServerHello or HelloRetryRequest carries the acceptance
      ;; signal in a different place, and a client that offered ECH must not
      ;; silently fall back to the outer handshake.
      (when (and (cl-ssl.handshake::handshake-state-ech-config hs-state)
                 (cl-ssl.handshake::handshake-state-ech-offered-p hs-state))
        (if (getf sh-data :hrr-group)
            (tls-client-check-ech-hrr hs-state payload sh-data ctx)
            (tls-client-check-ech-server-hello hs-state payload sh-data ctx))))))

(defun read-server-hello-done (stream hs-state)
  "Read ServerHelloDone and accumulate."
  (let ((record (cl-ssl.record::decode-record stream)))
    (unless record (error "Failed to read ServerHelloDone"))
    (let ((payload (cl-ssl.record::tls-record-payload record)))
      (when (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-server-hello-done+))
        (cl-ssl.handshake:append-handshake-message hs-state payload)))))

(defun tls-client-max-version (ctx)
  "The highest TLS version this context offers, defaulting to TLS 1.2 when
the context names no versions at all."
  (let ((max-version (loop for p in (tls-context-protocols ctx)
                           maximize (case p
                                      (:tls-1.0 #x0301)
                                      (:tls-1.1 #x0302)
                                      (:tls-1.2 #x0303)
                                      (:tls-1.3 #x0304)
                                      (otherwise 0)))))
    (or (and (plusp max-version) max-version) #x0303)))

(defun tls-client-offer-psk (ctx hs-state)
  "Load any pending PSK resumption offer into the state.
This has to happen BEFORE the ClientHello is built: the binder computation
inside encode-client-hello needs the hash type, which on resumption comes
from the cached session's suite rather than the one this handshake picks.
The offer is recorded on its own, since the PSK itself is cleared later if
the server does not select it: asking afterwards then reports the outcome
rather than whether we offered."
  (let ((pending (tls-context-pending-psk ctx)))
    (when pending
      (setf (cl-ssl.handshake::handshake-state-tls13-psk-offered hs-state) t)
      (setf (cl-ssl.handshake::handshake-state-tls13-psk hs-state)
            (getf pending :psk)
            (cl-ssl.handshake::handshake-state-tls13-psk-ticket hs-state)
            (ironclad-unsafe:hex-string-to-byte-array (getf pending :ticket-hex))
            (cl-ssl.handshake::handshake-state-tls13-psk-age-add hs-state)
            (or (getf pending :age-add) #(0 0 0 0))
            (cl-ssl.handshake::handshake-state-tls13-psk-issue-time hs-state)
            (or (getf pending :issue-time) (get-universal-time))
            (cl-ssl.handshake::handshake-state-tls13-early-data-max hs-state)
            (getf pending :max-early-data)
            (cl-ssl.handshake::handshake-state-tls13-early-data-cipher-suite
             hs-state)
            (getf pending :cipher-suite))
      (when (getf pending :cipher-suite)
        (setf (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
              (tls13-suite-hash-type (getf pending :cipher-suite)))))
    (setf (tls-context-pending-psk ctx) nil)))

(defun tls-client-init-state (ctx hs-state)
  "Fill in what we know before the ClientHello goes out: the version we
offer, our random, the first ALPN protocol, the SNI hostname, and any
pending resumption offer."
  (setf (cl-ssl.handshake::handshake-state-version hs-state)
        (tls-client-max-version ctx)
        (cl-ssl.handshake::handshake-state-client-random hs-state)
        (cl-ssl.crypto:generate-random-bytes 32))
  (when (tls-context-alpn-protocols ctx)
    (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state)
          (first (tls-context-alpn-protocols ctx))
          (cl-ssl.handshake::handshake-state-alpn-offer hs-state)
          (tls-context-alpn-protocols ctx)))
  (when (tls-context-hostname ctx)
    (setf (cl-ssl.handshake::handshake-state-hostname hs-state)
          (tls-context-hostname ctx)))
  (tls-client-offer-psk ctx hs-state)
  (tls-client-setup-early-data ctx hs-state)
  (tls-client-setup-ech ctx hs-state))

(defun tls-client-send-early-data (stream hs-state ctx)
  "Send the queued 0-RTT bytes under the early traffic keys."
  (let* ((psk (cl-ssl.handshake::handshake-state-tls13-psk hs-state))
         (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (suite
           (or (cl-ssl.handshake::handshake-state-tls13-early-data-cipher-suite
                hs-state)
               (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-len :element-type '(unsigned-byte 8)
                            :initial-element 0))
         (transcript
           (ecase hash-type
             (:sha256 (cl-ssl.crypto:sha256
                       (cl-ssl.handshake::handshake-state-handshake-messages
                        hs-state)))
             (:sha384 (cl-ssl.crypto:sha384
                       (cl-ssl.handshake::handshake-state-handshake-messages
                        hs-state)))))
         (early-secret (cl-ssl.crypto:tls13-extract-secret zeros psk hash-type))
         (secret (cl-ssl.crypto:tls13-derive-traffic-secret
                  early-secret "c e traffic" transcript hash-type))
         (key (cl-ssl.crypto:tls13-derive-traffic-key
               secret hash-type
               (tls13-suite-key-length suite hash-type)))
         (iv (cl-ssl.crypto:tls13-derive-traffic-iv secret hash-type))
         (aead (tls13-suite-aead suite))
         (data (tls-context-early-data ctx))
         (limit (min (length data)
                     (or (cl-ssl.handshake::handshake-state-tls13-early-data-max
                          hs-state)
                         0)))
         (seq 0)
         (pos 0))
    (setf (cl-ssl.handshake::handshake-state-tls13-early-data-write-key hs-state)
          key
          (cl-ssl.handshake::handshake-state-tls13-early-data-write-iv hs-state)
          iv
          (cl-ssl.handshake::handshake-state-tls13-early-data-write-seq hs-state)
          0
          (cl-ssl.handshake::handshake-state-tls13-early-data-retransmit hs-state)
          (subseq data 0 limit))
    (loop while (< pos limit)
          do (let* ((end (min limit (+ pos 16384)))
                    (chunk (subseq data pos end))
                    (encrypted (cl-ssl.crypto:tls13-record-encrypt
                                key iv seq
                                cl-ssl.record::+content-application-data+
                                chunk aead)))
               (send-record stream encrypted
                            :content-type cl-ssl.record::+content-application-data+
                            :version #x0303)
               (incf seq)
               (setf pos end)))
    (setf (cl-ssl.handshake::handshake-state-tls13-early-data-write-seq hs-state)
          seq)))

(defun tls-client-send-end-of-early-data (stream hs-state)
  "Send EndOfEarlyData under the early traffic keys (RFC 8446 4.5).
The following records switch to the handshake keys; this one does not."
  (let* ((key (cl-ssl.handshake::handshake-state-tls13-early-data-write-key
               hs-state))
         (iv (cl-ssl.handshake::handshake-state-tls13-early-data-write-iv
              hs-state))
         (seq (cl-ssl.handshake::handshake-state-tls13-early-data-write-seq
               hs-state))
         (aead (tls13-suite-aead
                (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
         (message (cl-ssl.handshake::encode-handshake
                   cl-ssl.handshake::+handshake-end-of-early-data+ #())))
    (unless key
      (error "No early-data write key for EndOfEarlyData"))
    (let ((encrypted
            (cl-ssl.crypto:tls13-record-encrypt
             key iv seq cl-ssl.record::+content-handshake+ message aead)))
      (send-record stream encrypted
                   :content-type cl-ssl.record::+content-application-data+
                   :version #x0303))
    (setf (cl-ssl.handshake::handshake-state-tls13-early-data-write-seq hs-state)
          (1+ seq))
    (cl-ssl.handshake:append-handshake-message hs-state message)
    (tls13-recompute-transcript hs-state)))

(defun tls-client-setup-early-data (ctx hs-state)
  "Decide whether this ClientHello offers 0-RTT and reset its bookkeeping."
  (setf (tls-context-early-data-status ctx) 0
        (cl-ssl.handshake::handshake-state-tls13-early-data-offered hs-state) nil
        (cl-ssl.handshake::handshake-state-tls13-early-data-accepted hs-state) nil
        (cl-ssl.handshake::handshake-state-tls13-early-data-retransmit hs-state)
        nil)
  (let ((data (tls-context-early-data ctx))
        (max (or (cl-ssl.handshake::handshake-state-tls13-early-data-max
                  hs-state)
                 0)))
    (when (and data (plusp max) (> (length data) max))
      ;; libssl rejects an SSL_write_early_data call past the session's
      ;; limit; failing here is better than silently truncating the payload.
      (error "Early data (~D bytes) exceeds the ticket limit (~D bytes)"
             (length data) max))
    (when (and data (plusp max))
      (setf (cl-ssl.handshake::handshake-state-tls13-early-data-offered
             hs-state)
            t))))

(defun tls-client-setup-ech (ctx hs-state)
  "Select an ECHConfig for this handshake, if the caller supplied one.
The configuration is either raw ECHConfigList bytes from a DNS HTTPS record or
an already parsed list.  This implementation deliberately disables PSK when
ECH is active: the outer ClientHello needs GREASE PSK, and a full handshake is
safer than advertising a real identity in the clear."
  (setf (tls-context-ech-accepted ctx) nil
        (tls-context-ech-status ctx) +tls-ech-status-not-configured+
        (tls-context-ech-retry-config-list ctx) nil
        (cl-ssl.handshake::handshake-state-ech-config hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-cipher-suite hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-hpke-context hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-enc hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-inner-message hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-outer-message hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-inner-random hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-offered-p hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-retry-configs hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-grease hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-accepted hs-state) nil
        (cl-ssl.handshake::handshake-state-ech-public-name hs-state) nil)
  (when (and (tls-context-ech-enabled ctx)
             (>= (cl-ssl.handshake::handshake-state-version hs-state) #x0304))
    (let* ((raw (tls-context-ech-configs ctx))
           (configs (cond ((null raw) nil)
                          ((typep raw '(vector (unsigned-byte 8)))
                           (cl-ssl.ech:parse-ech-config-list raw))
                          (t raw))))
      (multiple-value-bind (config suite)
          (cl-ssl.ech:select-ech-config configs)
        (if config
            (setf (tls-context-ech-status ctx) +tls-ech-status-not-tried+
                  (cl-ssl.handshake::handshake-state-ech-config hs-state)
                  config
                  (cl-ssl.handshake::handshake-state-ech-cipher-suite hs-state)
                  suite
                  (cl-ssl.handshake::handshake-state-ech-hpke-context hs-state)
                  nil
                  (cl-ssl.handshake::handshake-state-ech-enc hs-state) nil
                  (cl-ssl.handshake::handshake-state-ech-accepted hs-state) nil
                  (cl-ssl.handshake::handshake-state-tls13-psk hs-state) nil
                  (cl-ssl.handshake::handshake-state-tls13-psk-offered hs-state)
                  nil)
            (when (tls-context-ech-grease ctx)
              (setf (cl-ssl.handshake::handshake-state-ech-grease hs-state) t
                    (tls-context-ech-status ctx)
                    +tls-ech-status-grease+)))))))

(defun apply-hrr-transcript-fixup (hs-state)
  "Replace ClientHello1 in the transcript with the synthetic message_hash
entry RFC 8446 4.4.1 requires before the second ClientHello is appended."
  (let* ((msgs (cl-ssl.handshake::handshake-state-handshake-messages hs-state))
         (vec (make-array (length msgs) :element-type '(unsigned-byte 8))))
    (dotimes (i (length vec)) (setf (aref vec i) (aref msgs i)))
    ;; locate the HelloRetryRequest: the last server_hello message
    (let ((pos 0) (hrr-start nil))
      (loop while (< pos (length vec))
            do (let ((hlen (+ (* 256 (aref vec (+ pos 1)))
                            (* 256 (aref vec (+ pos 2)))
                            (aref vec (+ pos 3)))))
                 (when (= (aref vec pos) 2) (setf hrr-start pos))
                 (incf pos (+ 4 hlen))))
      (when hrr-start
        (cl-ssl.handshake::tls13-apply-hrr-transcript
         hs-state (subseq vec hrr-start)
         (cl-ssl.crypto:cipher-suite-prf-hash
          (or (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
              #xC02F)))))))

(defun tls-client-retry-requested-group (hs-state)
  "Replace all our key shares with one for the group the server asked for, and
clear the negotiated suite so the resent ClientHello offers the full list
again: RFC 8446 requires CH#2 suites to include the one already shared."
  (let ((group (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)))
    (multiple-value-bind (priv pub)
        (if (= group cl-ssl.handshake::+group-x25519mlkem768+)
            (cl-ssl.crypto:x25519mlkem768-key-pair)
            (cl-ssl.crypto:ecdh-generate-key (tls13-group-keyword group)))
      (setf (cl-ssl.handshake::handshake-state-tls13-key-share-private hs-state)
            (list (cons group priv))
            (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state)
            (list (cons group pub))
            (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state)
            group
            (cl-ssl.handshake::handshake-state-tls13-hrr hs-state)
            t
            (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
            nil))))

(defun tls-client-maybe-hello-retry-request (ctx stream hs-state)
  "Handle a TLS 1.3 HelloRetryRequest, if the server sent one: resend the
ClientHello for the group it named and read the real ServerHello."
  (when (and (= (cl-ssl.handshake::handshake-state-version hs-state) #x0304)
             (cl-ssl.handshake::handshake-state-tls13-hrr hs-state))
    (apply-hrr-transcript-fixup hs-state)
    (tls-client-retry-requested-group hs-state)
    (multiple-value-bind (message inner ech-p)
        (cl-ssl.handshake::encode-client-hello hs-state)
      (if ech-p
          (progn
            (send-record stream message
                         :content-type cl-ssl.record::+content-handshake+
                         :version #x0303)
            (cl-ssl.handshake:append-handshake-message hs-state inner))
          (send-handshake-record stream hs-state message)))
    (read-server-hello-for-client stream hs-state ctx)
    ;; CH#2 done; clear the HRR flag
    (setf (cl-ssl.handshake::handshake-state-tls13-hrr hs-state) nil)))

(defun tls-client-finish-pre13 (ctx stream hs-state)
  "The TLS 1.2 and earlier flow once the ServerHello has been read."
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
            (t (error "Unsupported cipher suite: ~A" negotiated-suite))))
)

;;; ---- resumable client handshake ----
;;;
;;; The mirror of TLS-SERVER-HANDSHAKE-STEP, and it exists because without it a
;;; client can only be built the blocking way: TLS-CLIENT-HANDSHAKE was one chain
;;; from ClientHello to Finished, so every client made with this library waited
;;; for the whole handshake in a single call. On an event loop that is fatal in
;;; the same process as the peer - the wait blocks in a read, the read holds the
;;; GVL, and the loop that owes this connection a reply never runs. It is also
;;; why a client in one of our own test suites could pass or hang depending on
;;; which thread reached a blocking read first.
;;;
;;; So the chain is cut at its message boundaries. Each phase is one message, one
;;; read or one write, and a phase that finds the peer has not finished sending
;;; returns :STARVED with the cursor left where it was. The next call re-enters
;;; that same phase and the record layer finishes the message from the reader's
;;; own saved phase, so a record that arrived in three pieces is read once.
;;;
;;; The boundaries are not cosmetic. A phase that has already appended to the
;;; transcript must never run twice, or the transcript hash covers doubled
;;; messages and neither side's Finished verifies. Message boundaries are where
;;; that cannot happen: everything a phase appends, it appends after the read
;;; that completes it.

(defstruct tls-client-progress
  ;; Which message this handshake is on. :CLIENT-HELLO through :HELLO-RETRY are
  ;; the run before the version is known, so nothing after them can be chosen
  ;; until the ServerHello says which it is. Everything after that is namespaced
  ;; by version, which is how %CLIENT-STEP knows which branch to hand it to.
  (phase :client-hello)
  ;; The master secret, for TLS 1.2 and earlier.
  ;;
  ;; The two key-exchange arms - RSA and ECDHE - each produce one and both then
  ;; need it for the Finished that follows, so on an event loop that Finished is a
  ;; later turn than the arm that made it. It cannot live in a local of the arm
  ;; that produced it, which is why this is here rather than the branch simply
  ;; being one phase.
  (master-secret nil))

(defun tls-client-progress-of (ctx)
  (or (tls-context-client-progress ctx)
      (setf (tls-context-client-progress ctx) (make-tls-client-progress))))

(defun reset-client-progress (ctx)
  "Start this context's next client handshake from the beginning."
  (setf (tls-context-client-progress ctx) (make-tls-client-progress)))

(defun %client-phase-in-version-p (phase prefix)
  "Whether PHASE belongs to the named version's run of messages."
  (let ((name (and (keywordp phase) (symbol-name phase))))
    (and name (> (length name) (length prefix))
         (string= prefix name :end2 (length prefix)))))

(defun %client-after-server-hello (progress ctx)
  "The phase that follows the ServerHello, which is where the version is known."
  (setf (tls-client-progress-phase progress)
        (if (= (cl-ssl.handshake::handshake-state-version
                (tls-context-handshake-state ctx))
               #x0304)
            :tls13-keys
            :tls12-certificate)))

(defun %client-step-pre-server-hello (phase ctx stream)
  "The messages before the version is known: ClientHello, ServerHello, and the
HelloRetryRequest that may follow it.

Nothing after these can be chosen until the ServerHello says which version the
peer wants, so they are a run of their own and share no code with either branch."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (case phase
      (:client-hello
       (tls-client-init-state ctx hs-state)
       (multiple-value-bind (message inner ech-p)
           (cl-ssl.handshake::encode-client-hello hs-state)
         (if ech-p
             ;; The network sees ClientHelloOuter; the transcript is the
             ;; ClientHelloInner the server will reconstruct.
             (progn
               (send-record stream message
                            :content-type cl-ssl.record::+content-handshake+
                            :version #x0303)
               (cl-ssl.handshake:append-handshake-message hs-state inner))
             (send-handshake-record stream hs-state message)))
       (when (cl-ssl.handshake::handshake-state-tls13-early-data-offered hs-state)
         (tls-client-send-early-data stream hs-state ctx))
       :server-hello)
      (:server-hello
       (read-server-hello-for-client stream hs-state ctx)
       :hello-retry)
      (:hello-retry
       (tls-client-maybe-hello-retry-request ctx stream hs-state)
       (%client-after-server-hello (tls-client-progress-of ctx) ctx))
      (t (error "Unknown pre-ServerHello client phase ~S" phase)))))

(defun %client-tls13-finish (ctx stream hs-state)
  "Our Certificate and Finished, then the switch to application keys.

One phase, because the transcript hash the application secrets are derived from is
snapshotted here and must be the hash through the *server's* Finished and not our
own (RFC 8446 7.1). Splitting it would let a resume take the snapshot a second
time, after our own Finished had already moved the transcript."
  (let ((th (copy-seq
             (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))))
    (setf (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin hs-state)
          th)
    (when (cl-ssl.handshake::handshake-state-tls13-early-data-accepted hs-state)
      (tls-client-send-end-of-early-data stream hs-state))
    (tls13-client-send-certificate stream hs-state ctx)
    (tls13-client-send-finished stream hs-state)
    ;; resumption_master_secret uses the transcript through the *client*
    ;; Finished (RFC 8446 7.1), which is what the server hashes when it
    ;; issues the ticket.
    (setf (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin hs-state)
          (copy-seq
           (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)))
    (tls13-switch-to-app-keys hs-state th)
    (setf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state) 0
          (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state) 0
          (tls-context-write-state ctx) :tls13
          (tls-context-read-state ctx) :tls13)
    :done))

(defun tls-client-usable-ech-retry-configs (hs-state)
  "The retry configurations this client can actually use, or NIL."
  (let ((configs
          (cl-ssl.handshake::handshake-state-ech-retry-configs hs-state)))
    (when configs
      (multiple-value-bind (config suite)
          (cl-ssl.ech:select-ech-config configs)
        (declare (ignore suite))
        (when config configs)))))

(defun tls-client-finish-ech (ctx hs-state)
  "Report a rejected ECH offer after the public name is authenticated.
The connection must not be used for application data; the condition carries
the server's retry configurations when it supplied usable ones.  RFC 9849
asks the client to send the ech_required alert before it gives up."
  (when (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state)
    (ignore-errors (%tls-send-alert ctx 2 +alert-ech-required+))
    (let ((configs (tls-client-usable-ech-retry-configs hs-state)))
      (setf (tls-context-ech-status ctx) +tls-ech-status-failed+
            (tls-context-ech-retry-config-list ctx)
            (when configs
              (cl-ssl.ech:serialize-ech-config-list configs)))
      (error 'tls-ech-rejected
             :public-name
             (cl-ssl.handshake::handshake-state-ech-public-name hs-state)
             :retry-configs configs))))

(defun %client-step-tls13 (phase ctx stream)
  "The TLS 1.3 client messages, in the order RFC 8446 has them.

One phase each, at message boundaries, so a resume cannot append anything to the
transcript twice."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (case phase
      (:tls13-keys
       (setf (cl-ssl.handshake::handshake-state-tls13-is-server hs-state) nil
             (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
             (tls13-suite-hash-type
              (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
       (tls13-recompute-transcript hs-state)
       (tls13-client-key-agreement hs-state)
       ;; Handshake traffic keys protect everything the server sends from here.
       (tls13-derive-handshake-keys hs-state)
       :tls13-encrypted-extensions)
      (:tls13-encrypted-extensions
       (tls13-client-read-encrypted-extensions stream hs-state ctx)
       ;; On PSK resumption the server normally omits Certificate and
       ;; CertificateVerify.  It may still send CertificateRequest; peek for
       ;; it, then go straight to Finished when it is absent.
       (if (cl-ssl.handshake::handshake-state-tls13-psk-accepted hs-state)
           (progn
             (tls13-client-maybe-read-cert-request stream hs-state)
             (if (cl-ssl.handshake::handshake-state-tls13-cert-request-context
                  hs-state)
                 :tls13-certificate
                 :tls13-server-finished))
           :tls13-certificate-request))
      (:tls13-certificate-request
       (tls13-client-maybe-read-cert-request stream hs-state)
       :tls13-certificate)
      (:tls13-certificate
       (process-tls13-certificate
        (tls13-recv-handshake-message stream hs-state
                                      cl-ssl.handshake::+handshake-certificate+)
        hs-state ctx)
       :tls13-certificate-verify)
      (:tls13-certificate-verify
       (tls13-client-verify-certificate-verify stream hs-state)
       :tls13-server-finished)
      (:tls13-server-finished
       (tls13-client-verify-server-finished stream hs-state)
       :tls13-client-finished)
      (:tls13-client-finished
       (prog1 (%client-tls13-finish ctx stream hs-state)
         (tls-client-finish-ech ctx hs-state)))
      (t (error "Unknown TLS 1.3 client phase ~S" phase)))))

(defun %client-tls12-secret (ctx stream hs-state)
  "Do the TLS 1.2 key exchange and leave the master secret on the progress.

The two arms of what was one branch. RSA encrypts a pre-master secret with the
server's key; ECDHE does a Diffie-Hellman and sends the public half. Either way
the result is a master secret that the Finished after it needs, which is why it
is kept on the progress rather than in a local of this function."
  (let* ((negotiated-suite (cl-ssl.handshake::handshake-state-cipher-suite hs-state))
         (version (cl-ssl.handshake::handshake-state-version hs-state))
         (progress (tls-client-progress-of ctx)))
    (cond
      ((rsa-cipher-suite-p negotiated-suite)
       (let* ((pms (cl-ssl.crypto:generate-pre-master-secret version))
              (server-pub (cl-ssl.handshake::handshake-state-server-key-pub hs-state))
              (encrypted (cl-ssl.crypto:rsa-encrypt-pre-master-secret server-pub pms)))
         (send-client-key-exchange-rsa stream hs-state encrypted)
         (setf (tls-client-progress-master-secret progress)
               (derive-keys hs-state negotiated-suite pms ctx version))))
      ((ecdhe-cipher-suite-p negotiated-suite)
       (let ((group (curve-id-to-group
                     (or (cl-ssl.handshake::handshake-state-server-curve hs-state)
                         #x0017))))
         (multiple-value-bind (private-key-x public-key-bytes)
             (cl-ssl.crypto:ecdh-generate-key group)
           (setf (cl-ssl.handshake::handshake-state-private-key hs-state)
                 private-key-x)
           (let ((pms (cl-ssl.crypto:ecdh-agree
                       private-key-x
                       (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                       group)))
             (send-client-key-exchange stream hs-state public-key-bytes)
             (setf (tls-client-progress-master-secret progress)
                   (derive-keys hs-state negotiated-suite pms ctx version))))))
      (t (error "Unsupported cipher suite: ~A" negotiated-suite)))))

(defun %client-step-tls12 (phase ctx stream progress)
  "The TLS 1.2 and earlier client messages.

The key exchange is its own phase because its two arms produce a master secret
the Finished after it needs, and on an event loop those are two turns apart."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (case phase
      (:tls12-certificate
       (process-server-certificate stream hs-state ctx)
       :tls12-key-exchange)
      (:tls12-key-exchange
       ;; ServerKeyExchange is only sent for ECDHE suites, so for RSA this phase
       ;; does nothing and the next one follows straight on.
       (when (ecdhe-cipher-suite-p
              (cl-ssl.handshake::handshake-state-cipher-suite hs-state))
         (process-server-key-exchange stream hs-state))
       :tls12-server-hello-done)
      (:tls12-server-hello-done
       (read-server-hello-done stream hs-state)
       :tls12-client-key-exchange)
      (:tls12-client-key-exchange
       (%client-tls12-secret ctx stream hs-state)
       :tls12-client-finished)
      (:tls12-client-finished
       (send-client-finished stream hs-state ctx
                             (tls-client-progress-master-secret progress))
       ;; Both key-exchange arms come through here, not only RSA: the server's
       ;; ChangeCipherSpec and Finished are read after ours in either, and
       ;; reading them is also what switches this context into its application
       ;; read state. Routing ECDHE straight to :done skipped that, so the
       ;; handshake reported success and every later record was decoded with the
       ;; pre-application keys - quietly, and as garbage.
       :tls12-server-finished)
      (:tls12-server-finished
       (prog1 (read-server-changespec-and-finished
               stream hs-state ctx (tls-client-progress-master-secret progress))
         (tls-client-finish-ech ctx hs-state))
       :done)
      (t (error "Unknown TLS 1.2 client phase ~S" phase)))))

(defun %client-step (phase ctx stream progress)
  "Do one message of the client handshake. Non-blocking: nothing here waits."
  (cond
    ((%client-phase-in-version-p phase "TLS13")
     (%client-step-tls13 phase ctx stream))
    ((%client-phase-in-version-p phase "TLS12")
     (%client-step-tls12 phase ctx stream progress))
    (t (%client-step-pre-server-hello phase ctx stream))))

(defun %client-handshake-ensure-state (ctx)
  "Make the handshake state this context needs, if it has not got one.

TLS-HANDSHAKE does this before it picks a role, and the client went through it.
A step function cannot rely on that: an event-loop caller holds a context it
made itself and calls the step directly, which is the whole reason the step
exists, so there is no TLS-HANDSHAKE in its path to have done it.

The role marker is set here for the same reason: a client is not a server, and
key assignment branches on it."
  (unless (tls-context-handshake-state ctx)
    (setf (tls-context-handshake-state ctx)
          (cl-ssl.handshake::init-handshake-state))
    (setf (cl-ssl.handshake::handshake-state-tls13-is-server
           (tls-context-handshake-state ctx))
          nil)))

(defun tls-client-handshake-step (ctx stream)
  "One resumable step of the client handshake in CTX over STREAM.

Returns (values CTX STATUS), where STATUS is:

  :done      - the handshake is finished and CTX is ready for application data
  :starved   - the peer has not sent the next message yet; feed STREAM and call
               again
  :peer-gone - the connection ended part way through

A caller on an event loop calls this from its read callback, gives the GVL back
between calls, and gets on with something else while the peer is still talking.
The cursor is on CTX, not in a local here, because a handshake that returns to
its caller between messages has nowhere else to keep it."
  (%client-handshake-ensure-state ctx)
  ;; The record reader is bound for the whole step, not per phase: it is what
  ;; carries a half-read record from one turn of the loop to the next, and the
  ;; record layer makes a fresh one when this is unbound. A record that arrives
  ;; in two pieces would then be started again from its first byte on the second
  ;; turn, and a handshake whose peer did that would simply never finish - with
  ;; no error to say so, since each attempt was individually well formed.
  (let ((cl-ssl.record::*record-reader*
          (or (tls-context-record-reader ctx)
              (setf (tls-context-record-reader ctx)
                    (cl-ssl.record::make-tls-record-reader))))
        (progress (tls-client-progress-of ctx)))
    (loop
      (let ((phase (tls-client-progress-phase progress)))
        (when (eq phase :done)
          (return (values ctx :done)))
        (handler-case
            (setf (tls-client-progress-phase progress)
                  (%client-step phase ctx stream progress))
          ;; A message that is not all here yet. The cursor has not moved, so the
          ;; next call re-enters this phase and read-record finishes the record
          ;; from the reader's saved phase rather than from its first byte.
          (cl-ssl::tls-need-more-input ()
            (return (values ctx :starved)))
          (cl-ssl::tls-peer-closed ()
            (return (values ctx :peer-gone))))))))

(defun tls-client-handshake (ctx stream)
  "Perform client-side TLS handshake, waiting for each message.

The loop around TLS-CLIENT-HANDSHAKE-STEP, for a caller with nothing better to do
than wait. On an event loop the step function is called directly instead, which
is the only reason the step function exists."
  (reset-client-progress ctx)
  (loop
    (multiple-value-bind (c status) (tls-client-handshake-step ctx stream)
      (case status
        (:done (return c))
        (:peer-gone (cl-ssl::peer-closed "TLS handshake"))
        (t nil)))))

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

;; TLS13-RECOMPUTE-TRANSCRIPT is defined in certificate.lisp ("moved from
;; main.lisp so it is available in FFI builds"): defining it here as well
;; redefined it on every load of cl-ssl-lisp-core.

(defun tls13-record-handshake-keys (hs-state hash-type key-len c-hs-traffic
                                     s-hs-traffic)
  "Record the handshake traffic secrets and the keys and IVs derived from them."
  (setf (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret hs-state)
        c-hs-traffic)
  (setf (cl-ssl.handshake::handshake-state-tls13-s-hs-traffic-secret hs-state)
        s-hs-traffic)
  (setf (cl-ssl.handshake::handshake-state-tls13-client-handshake-key hs-state)
        (cl-ssl.crypto:tls13-derive-traffic-key c-hs-traffic hash-type key-len))
  (setf (cl-ssl.handshake::handshake-state-tls13-client-handshake-iv hs-state)
        (cl-ssl.crypto:tls13-derive-traffic-iv c-hs-traffic hash-type))
  (setf (cl-ssl.handshake::handshake-state-tls13-server-handshake-key hs-state)
        (cl-ssl.crypto:tls13-derive-traffic-key s-hs-traffic hash-type key-len))
  (setf (cl-ssl.handshake::handshake-state-tls13-server-handshake-iv hs-state)
        (cl-ssl.crypto:tls13-derive-traffic-iv s-hs-traffic hash-type)))

(defun tls13-derive-handshake-keys (hs-state)
  "Derive TLS 1.3 handshake traffic keys from ECDH shared secret.
Requires transcript through ServerHello.
When a resumption PSK was accepted (server) or offered-and-accepted
(client), the early secret binds to it per RFC 8446 Section 7.1."
  (let* ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-len :element-type '(unsigned-byte 8)
                            :initial-element 0))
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
         (c-hs-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                        handshake-secret "c hs traffic" transcript hash-type))
         (s-hs-traffic (cl-ssl.crypto:tls13-derive-traffic-secret
                        handshake-secret "s hs traffic" transcript hash-type)))
    (setf (cl-ssl.handshake::handshake-state-tls13-early-secret hs-state)
          early-secret
          (cl-ssl.handshake::handshake-state-master-secret hs-state)
          handshake-secret)
    (tls13-record-handshake-keys hs-state hash-type key-len
                                 c-hs-traffic s-hs-traffic)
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

(defvar *tls13-recv-record-function* nil
  "Test hook replacing TLS13-RECV-RECORD when non-NIL.")

(defun %tls13-recv-record-default (stream hs-state phase)
  (loop
    do (let ((record (cl-ssl.record::decode-record stream)))
         (unless record (cl-ssl::peer-closed "TLS 1.3 record"))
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
                (cond
                  (ct
                   (when (cl-ssl.handshake::handshake-state-tls13-early-data-skip hs-state)
                     (setf (cl-ssl.handshake::handshake-state-tls13-early-data-skip hs-state)
                           nil))
                   (incf (cl-ssl.handshake::handshake-state-tls13-handshake-read-seq hs-state))
                   (return (values ct plaintext)))
                  ((cl-ssl.handshake::handshake-state-tls13-early-data-skip hs-state)
                   ;; The server rejected 0-RTT; these records are encrypted
                   ;; with keys it did not accept. Drop them until the first
                   ;; handshake-key record.
                   nil)
                  (t
                   (error "TLS 1.3 record decryption failed (bad auth tag) seq=~A suite=#x~4,'0X key=~{~2,'0X~} iv=~{~2,'0X~}"
                          seq-num
                          (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                          (coerce key 'list) (coerce iv 'list))))))))))))

(defun tls13-recv-record (stream hs-state &optional (phase :handshake))
  "Read and decrypt a TLS 1.3 record (server side reads client records).
Skips compatibility ChangeCipherSpec records. Returns (values content-type plaintext)."
  (if *tls13-recv-record-function*
      (funcall *tls13-recv-record-function* stream hs-state phase)
      (%tls13-recv-record-default stream hs-state phase)))

(defun tls13-read-client-early-data (stream hs-state ctx)
  "Read 0-RTT records until the client's EndOfEarlyData message.
Returns when EndOfEarlyData has been appended to the transcript."
  (unless (cl-ssl.handshake::handshake-state-tls13-early-data-read-key hs-state)
    (tls13-derive-early-read-keys hs-state))
  (loop
    (let ((record (cl-ssl.record::decode-record stream)))
      (unless record (cl-ssl::peer-closed "TLS 1.3 early data"))
      (unless (= (cl-ssl.record::tls-record-content-type record)
                 cl-ssl.record::+content-change-cipher-spec+)
        (let* ((payload (cl-ssl.record::tls-record-payload record))
               (aead (tls13-suite-aead
                      (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
               (early-key
                 (cl-ssl.handshake::handshake-state-tls13-early-data-read-key
                  hs-state))
               (early-iv
                 (cl-ssl.handshake::handshake-state-tls13-early-data-read-iv
                  hs-state))
               (early-seq
                 (cl-ssl.handshake::handshake-state-tls13-early-data-read-seq
                  hs-state)))
          (multiple-value-bind (early-type early-plain)
              (cl-ssl.crypto:tls13-record-decrypt
               early-key early-iv early-seq payload aead)
            (cond
              ((and early-type
                    (= early-type cl-ssl.record::+content-application-data+))
               (incf (cl-ssl.handshake::handshake-state-tls13-early-data-read-seq
                      hs-state))
               (let ((total (+ (reduce #'+ (tls-context-early-data-received ctx)
                                       :key #'length :initial-value 0)
                               (length early-plain))))
                 (when (> total
                          (or (cl-ssl.handshake::handshake-state-tls13-early-data-max
                               hs-state)
                              0))
                   (error "Early data exceeds the ticket's limit")))
               (setf (tls-context-early-data-received ctx)
                     (nconc (tls-context-early-data-received ctx)
                            (list early-plain))))
              ;; RFC 8446 4.5: EndOfEarlyData is encrypted under
              ;; client_early_traffic_secret, so it arrives on this key.
              ((and early-type
                    (= early-type cl-ssl.record::+content-handshake+)
                    (>= (length early-plain) 4)
                    (= (aref early-plain 0)
                       cl-ssl.handshake::+handshake-end-of-early-data+))
               (incf (cl-ssl.handshake::handshake-state-tls13-early-data-read-seq
                      hs-state))
               (cl-ssl.handshake:append-handshake-message hs-state early-plain)
               (tls13-recompute-transcript hs-state)
               (return))
              (early-type
               (error "Unexpected early-data content type ~D" early-type))
              (t
               (multiple-value-bind (handshake-key handshake-iv)
                   (tls13-read-keys hs-state :handshake)
                 (let ((handshake-seq
                         (cl-ssl.handshake::handshake-state-tls13-handshake-read-seq
                          hs-state)))
                   (multiple-value-bind (type plain)
                       (cl-ssl.crypto:tls13-record-decrypt
                        handshake-key handshake-iv handshake-seq payload aead)
                     (unless type
                       (error "No early-data or handshake key matched the record"))
                     (unless (and (= type cl-ssl.record::+content-handshake+)
                                  (>= (length plain) 4)
                                  (= (aref plain 0)
                                     cl-ssl.handshake::+handshake-end-of-early-data+))
                       (error "Expected EndOfEarlyData after 0-RTT data"))
                     (incf (cl-ssl.handshake::handshake-state-tls13-handshake-read-seq
                            hs-state))
                     (cl-ssl.handshake:append-handshake-message hs-state plain)
                     (tls13-recompute-transcript hs-state)
                     (return))))))))))))

(defun tls13-send-handshake-message (stream hs-state message-bytes &optional (phase :handshake))
  "Append full handshake message to transcript, recompute hash, send encrypted."
  (cl-ssl.handshake:append-handshake-message hs-state message-bytes)
  (tls13-recompute-transcript hs-state)
  (tls13-send-record stream hs-state cl-ssl.record::+content-handshake+ message-bytes phase))

(defun %tls13-hs-buffer (hs-state)
  "The handshake byte buffer of HS-STATE: decrypted handshake record payloads
not yet taken as whole messages."
  (or (cl-ssl.handshake::handshake-state-tls13-pending-message hs-state)
      (setf (cl-ssl.handshake::handshake-state-tls13-pending-message hs-state)
            (make-array 0 :element-type '(unsigned-byte 8)
                          :adjustable t :fill-pointer 0))))

(defun %tls13-buffered-message-length (buf)
  "The length of the whole handshake message at the front of BUF (header
included), or NIL when it is not all there yet."
  (when (>= (length buf) 4)
    (let ((total (+ 4 (logior (ash (aref buf 1) 16)
                              (ash (aref buf 2) 8)
                              (aref buf 3)))))
      (and (>= (length buf) total) total))))

(defun %tls13-fill-handshake-buffer (stream hs-state phase)
  "Read handshake records until a whole message is at the front of the
buffer. RFC 8446 5.1: one record may carry several handshake messages
(servers commonly send EncryptedExtensions, Certificate, CertificateVerify
and Finished in one) and one message may span several records (a long
certificate chain). Each record goes into the buffer as soon as it is
decrypted, so a stepped handshake that is starved between records loses
nothing. Returns the buffer and the message length."
  (let ((buf (%tls13-hs-buffer hs-state)))
    (loop
      (let ((total (%tls13-buffered-message-length buf)))
        (when total (return (values buf total))))
      (multiple-value-bind (ct payload)
          (tls13-recv-record stream hs-state phase)
        (unless (= ct cl-ssl.record::+content-handshake+)
          (error "Expected handshake record, got content type ~A" ct))
        (loop for b across payload do (vector-push-extend b buf))))))

(defun %tls13-take-buffered-message (buf total)
  "Remove the first TOTAL bytes of BUF and return them as a fresh vector."
  (let ((msg (subseq buf 0 total))
        (rest (- (length buf) total)))
    (replace buf buf :start2 total)
    (setf (fill-pointer buf) rest)
    msg))

(defun tls13-peek-handshake-type (stream hs-state &optional (phase :handshake))
  "The type of the next handshake message, read but not taken."
  (multiple-value-bind (buf total) (%tls13-fill-handshake-buffer stream hs-state phase)
    (declare (ignore total))
    (aref buf 0)))

(defun tls13-next-handshake-message (stream hs-state &optional (phase :handshake))
  "Take the next whole handshake message: (values type message), MESSAGE with
its 4-byte header."
  (multiple-value-bind (buf total) (%tls13-fill-handshake-buffer stream hs-state phase)
    (let ((msg (%tls13-take-buffered-message buf total)))
      (values (aref msg 0) msg))))

(defun tls13-recv-handshake-message (stream hs-state expected-type &optional (phase :handshake))
  "Take the next handshake message, check its type, append it to the
transcript. Returns the message payload (without header)."
  (multiple-value-bind (type msg) (tls13-next-handshake-message stream hs-state phase)
    (unless (= type expected-type)
      (error "Expected handshake message type ~A, got ~A" expected-type type))
    (cl-ssl.handshake:append-handshake-message hs-state msg)
    (tls13-recompute-transcript hs-state)
    (subseq msg 4)))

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
        (saved-random (cl-ssl.handshake::handshake-state-server-random hs-state))
        (ech-p (and (cl-ssl.handshake::handshake-state-ech-accepted hs-state)
                    (cl-ssl.handshake::handshake-state-ech-inner-message
                     hs-state))))
    ;; Empty public key signals HRR: encode-server-hello-extensions emits
    ;; a bare 2-byte group with no key exchange data (matching OpenSSL).
    (setf (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state)
          nil
          (cl-ssl.handshake::handshake-state-server-random hs-state)
          +tls13-hrr-random+)
    (when ech-p
      (setf (cl-ssl.handshake::handshake-state-ech-hrr-confirmation hs-state)
            (make-array 8 :element-type '(unsigned-byte 8)
                        :initial-element 0)))
    (let ((sh-msg (cl-ssl.handshake::encode-server-hello hs-state)))
      (when ech-p
        (let* ((hash-type
                 (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
               (transcript
                 (concatenate
                  '(vector (unsigned-byte 8))
                  (cl-ssl.handshake::handshake-state-handshake-messages hs-state)
                  sh-msg))
               (hash (ecase hash-type
                       (:sha256 (cl-ssl.crypto:sha256 transcript))
                       (:sha384 (cl-ssl.crypto:sha384 transcript))))
               (confirmation
                 (cl-ssl.ech:ech-hrr-accept-confirmation
                  (cl-ssl.handshake::handshake-state-client-random hs-state)
                  hash hash-type)))
          (setf (cl-ssl.handshake::handshake-state-ech-hrr-confirmation hs-state)
                confirmation
                sh-msg (cl-ssl.handshake::encode-server-hello hs-state))))
      ;; The final ServerHello must not repeat the HRR extension.
      (setf (cl-ssl.handshake::handshake-state-ech-hrr-confirmation hs-state)
            nil)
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

(defun tls13-read-second-client-hello (stream hs-state)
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
             (let* ((ch-body (subseq payload 4))
                    (client-hello
                      (cl-ssl.handshake::decode-client-hello ch-body))
                    (ech-outer (getf client-hello :ech-outer)))
               (when (cl-ssl.handshake::handshake-state-ech-accepted hs-state)
                 (unless ech-outer
                   (error "ECH: second ClientHelloOuter lacks the ECH extension"))
                 (unless (zerop (length (getf ech-outer :enc)))
                   (error "ECH: second ClientHelloOuter has a non-empty enc"))
                 (let* ((outer-payload (getf ech-outer :payload))
                        (offset (getf ech-outer :payload-offset))
                        (aad (copy-seq ch-body)))
                   (fill aad 0 :start offset
                         :end (+ offset (length outer-payload)))
                   (let* ((plain
                            (cl-ssl.ech:hpke-open
                             (cl-ssl.handshake::handshake-state-ech-hpke-context
                              hs-state)
                             aad outer-payload))
                          (inner-body
                            (cl-ssl.handshake::reconstruct-ech-client-hello-inner
                             ch-body plain))
                          (inner-payload
                            (cl-ssl.handshake::encode-handshake
                             cl-ssl.handshake::+handshake-client-hello+
                             inner-body)))
                     (setf payload inner-payload
                           ch-body inner-body
                           client-hello
                           (cl-ssl.handshake::decode-client-hello inner-body)
                           (cl-ssl.handshake::handshake-state-ech-inner-message hs-state)
                           inner-payload
                           (cl-ssl.handshake::handshake-state-ech-inner-random hs-state)
                           (subseq inner-payload 6 38)
                           (cl-ssl.handshake::handshake-state-client-random
                            hs-state)
                           (subseq inner-payload 6 38)))))
               (cl-ssl.handshake:append-handshake-message hs-state payload)
               (tls13-recompute-transcript hs-state)
               (let ((ks (getf client-hello :key-shares)))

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
             (return (values))))))))

(defun tls13-group-keyword (group)
  "The crypto keyword for a TLS named-group ID, defaulting to secp256r1.
X25519MLKEM768 is handled separately: it is a KEM, not an ECDH curve."
  (cond ((= group cl-ssl.handshake::+group-x25519+) :x25519)
        ((= group cl-ssl.handshake::+group-secp384r1+) :secp384r1)
        ((= group cl-ssl.handshake::+group-x25519mlkem768+) :x25519mlkem768)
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
    (tls13-read-second-client-hello stream hs-state))
)

(defun tls13-server-key-exchange (hs-state)
  "Generate the server key share for the selected group and agree on the
shared secret with the client share already in HS-STATE."
  (let* ((group (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state))
         (peer-share (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)))
    (if (= group cl-ssl.handshake::+group-x25519mlkem768+)
        (multiple-value-bind (server-share shared-secret)
            (cl-ssl.crypto:x25519mlkem768-encapsulate peer-share)
          ;; Encapsulation is the server's whole side of ML-KEM; there is no
          ;; long-lived private half to keep after it.
          (setf (cl-ssl.handshake::handshake-state-tls13-key-share-private hs-state)
                nil)
          (setf (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state)
                server-share)
          (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                shared-secret))
        (let ((curve (tls13-group-keyword group)))
          (multiple-value-bind (priv pub)
              (cl-ssl.crypto:ecdh-generate-key curve)
            (setf (cl-ssl.handshake::handshake-state-tls13-key-share-private hs-state)
                  priv)
            (setf (cl-ssl.handshake::handshake-state-tls13-key-share-public hs-state)
                  pub)
            (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                  (cl-ssl.crypto:ecdh-agree priv peer-share curve)))))))

(defun tls13-send-server-hello (stream hs-state)
  "ServerHello in plaintext, then the middlebox-compat ChangeCipherSpec.
The pre_shared_key extension is included iff a PSK binder was accepted."
  (when (null (cl-ssl.handshake::handshake-state-server-random hs-state))
    (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
          (cl-ssl.crypto:generate-random-bytes 32)))
  (when (cl-ssl.handshake::handshake-state-tls13-psk hs-state)
    (setf (cl-ssl.handshake::handshake-state-tls13-psk-accepted hs-state) t))
  (let ((sh-msg (cl-ssl.handshake::encode-server-hello hs-state)))
    (when (cl-ssl.handshake::handshake-state-ech-accepted hs-state)
      (let* ((modified (copy-seq sh-msg))
             (hash-type
              (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
             (transcript
              (concatenate
               '(vector (unsigned-byte 8))
               (cl-ssl.handshake::handshake-state-handshake-messages hs-state)
               (progn
                 ;; ServerHello.random occupies bytes 6..37 of the message.
                 (fill modified 0 :start 30 :end 38)
                 modified)))
             (hash (ecase hash-type
                     (:sha256 (cl-ssl.crypto:sha256 transcript))
                     (:sha384 (cl-ssl.crypto:sha384 transcript))))
             (confirmation
              (cl-ssl.ech:ech-accept-confirmation
               (cl-ssl.handshake::handshake-state-ech-inner-random hs-state)
               hash hash-type))
             (random
              (copy-seq
               (cl-ssl.handshake::handshake-state-server-random hs-state))))
        (replace modified confirmation :start1 30)
        (replace random confirmation :start1 24)
        (setf sh-msg modified
              (cl-ssl.handshake::handshake-state-server-random hs-state)
              random)))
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

(defun tls13-derive-early-read-keys (hs-state)
  "Derive the client's 0-RTT traffic keys from the accepted PSK."
  (let* ((psk (cl-ssl.handshake::handshake-state-tls13-psk hs-state))
         (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (suite (cl-ssl.handshake::handshake-state-cipher-suite hs-state))
         (messages (cl-ssl.handshake::handshake-state-handshake-messages hs-state))
         (ch-len (+ 4 (logior (ash (aref messages 1) 16)
                              (ash (aref messages 2) 8)
                              (aref messages 3))))
         (ch (subseq messages 0 ch-len))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-len :element-type '(unsigned-byte 8)
                            :initial-element 0))
         (transcript (ecase hash-type
                       (:sha256 (cl-ssl.crypto:sha256 ch))
                       (:sha384 (cl-ssl.crypto:sha384 ch))))
         (early-secret (cl-ssl.crypto:tls13-extract-secret zeros psk hash-type))
         (secret (cl-ssl.crypto:tls13-derive-traffic-secret
                  early-secret "c e traffic" transcript hash-type))
         (key (cl-ssl.crypto:tls13-derive-traffic-key
               secret hash-type
               (tls13-suite-key-length suite hash-type)))
         (iv (cl-ssl.crypto:tls13-derive-traffic-iv secret hash-type)))
    (setf (cl-ssl.handshake::handshake-state-tls13-early-data-read-key hs-state)
          key
          (cl-ssl.handshake::handshake-state-tls13-early-data-read-iv hs-state)
          iv
          (cl-ssl.handshake::handshake-state-tls13-early-data-read-seq hs-state)
          0)))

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
    (when (cl-ssl.handshake::handshake-state-tls13-early-data-accepted hs-state)
      (push (cl-ssl.handshake::encode-extension
             cl-ssl.handshake::+ext-early-data+ #())
            ee-parts))
    ;; A client that offered ECH but was not decrypted gets the current
    ;; configurations so it can retry on a fresh connection.
    (let ((configs (tls-context-ech-server-configs ctx)))
      (when (and configs
                 (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state))
        (push (cl-ssl.handshake::encode-extension
               cl-ssl.handshake::+ext-encrypted-client-hello+
               (cl-ssl.ech:serialize-ech-config-list
                (mapcar (lambda (entry) (getf entry :config)) configs)))
              ee-parts)))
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
  (let* ((leaf (tls-context-certificate ctx))
         (chain (or (tls-context-certificate-chain ctx) (list leaf)))
         (ocsp (and (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)
                    (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state))))
    (tls13-send-handshake-message stream hs-state
                                  (cl-ssl.handshake::encode-tls13-certificate
                                   (cons (if ocsp
                                             (list :der leaf :ocsp ocsp)
                                             leaf)
                                         (rest chain))))))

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

(defun tls13-client-auth-asked-p (hs-state)
  "True when we sent a CertificateRequest, so a client Certificate and
CertificateVerify are expected back (RFC 8446 4.4.2)."
  (cl-ssl.handshake::handshake-state-tls13-cert-request-context hs-state))

(defun tls13-read-client-certificate (stream hs-state ctx)
  "Read and check the client Certificate, when we asked for one."
  (when (tls13-client-auth-asked-p hs-state)
    (let ((req-ctx (cl-ssl.handshake::handshake-state-tls13-cert-request-context
                    hs-state))
          (cert-payload (tls13-recv-handshake-message
                         stream hs-state cl-ssl.handshake::+handshake-certificate+)))
      (setf (cl-ssl.handshake::handshake-state-tls13-client-cert-received hs-state) t)
      (process-client-certificate cert-payload req-ctx ctx))))

(defun tls13-read-client-certificate-verify (stream hs-state)
  "Read and check the client CertificateVerify, when we asked for one.
It is signed with the CLIENT context string and covers the transcript through
the client Certificate, so the hash is taken before the message is read and
before it joins the transcript."
  (when (tls13-client-auth-asked-p hs-state)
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
    ;; The transcript now covers ClientHello...client Finished, which is the
    ;; input resumption_master_secret needs when we issue the ticket.
    (setf (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin hs-state)
          (copy-seq
           (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)))
    ;; Enforce fail-if-no-peer-cert AFTER a clean handshake
    (when (and (eq (tls-context-verify-mode ctx) :fail-if-no-peer-cert)
               (not (cl-ssl.handshake::handshake-state-tls13-client-cert-received
                     hs-state)))
      (error "Client did not provide a certificate")))
)

(defstruct tls-server-progress
  ;; Where a server handshake has got to, so it can be stopped where the peer
  ;; stopped talking and picked up when the peer talks again. This is state on
  ;; the context rather than a local in the handshake, because a handshake on an
  ;; event loop returns to its caller between every message the peer sends, and a
  ;; local would be gone by the time the next one arrives. :CLIENT-HELLO is the
  ;; first read, which is its own phase because nothing after it can be chosen
  ;; until the hello says which version the peer wants. :SERVER-FLIGHT is the run
  ;; of writes up to and including our Finished, none of which wait for anything.
  ;; :CLIENT-FLIGHT is the run of reads that follow it, where each step is one
  ;; client message. The TLS 1.2 phases are the same idea for a version whose
  ;; server flight is followed by a key exchange and a Finished.
  (phase :client-hello)
  ;; Which client message the :client-flight run is waiting for: 0 is the
  ;; Certificate, 1 the CertificateVerify, 2 the Finished.
  (client-step 0)
  ;; The handshake bytes of the ClientHello so far, since it may take more than
  ;; one record and more than one step to arrive in full.
  (hello nil)
  ;; The transcript hash through our Finished, snapshotted once, because the
  ;; application secrets are derived from it and the transcript moves on after.
  (after-finished-hash nil)
  ;; The peer's key exchange, kept for the step that turns it into keys. On the
  ;; event loop the ClientKeyExchange and the Finished that needs it are two
  ;; turns apart, so the value cannot live in a local of one step.
  (key-exchange nil))

(defun tls-server-progress-of (ctx)
  "The progress record for CTX, started if this is the first step of this
connection. A context reused for a second connection must not inherit where the
first one got to, so the handshake starts a new one."
  (or (tls-context-server-progress ctx)
      (setf (tls-context-server-progress ctx) (make-tls-server-progress))))

(defun connection-record-reader (ctx)
  "The record reader for this connection, made if this is the first record.
Every read of this connection resumes it, so a record the peer has half sent is
finished rather than read from its first byte again."
  (or (tls-context-record-reader ctx)
      (setf (tls-context-record-reader ctx)
            (cl-ssl.record::make-tls-record-reader))))

(defun reset-server-progress (ctx phase)
  "Start this connection's progress again, at PHASE. A context can serve more
than one connection in turn, and the second one must not resume into the first
one's position."
  (setf (tls-context-server-progress ctx)
        (make-tls-server-progress :phase phase)))

(defun handshake-body-length (bytes)
  "The body length a TLS handshake header announces. The length is three bytes,
big-endian, which is why a hello can be spread over records and still be whole
for one length."
  (if (< (length bytes) 4)
      nil
      (+ (ash (aref bytes 1) 16) (ash (aref bytes 2) 8) (aref bytes 3))))

(defun whole-client-hello-p (bytes)
  "True when BYTES holds a ClientHello message in full, header included."
  (let ((body (handshake-body-length bytes)))
    (and body (<= (+ 4 body) (length bytes)))))

(defconstant +tls-max-client-hello+ 65536
  "Ceiling on the handshake bytes of one ClientHello. The message length is
three bytes, so a peer may announce 16 MiB and dribble it in a record at a
time; a real ClientHello carrying a full certificate chain is a few tens of
kilobytes at most, and 64 KiB is what the common TLS stacks cap a handshake
message at. Past this the hello is refused rather than buffered.

Refused with an error rather than an alert: this is decided before any keys
exist, so there is no encrypted channel yet to carry a decode_error
(RFC 8446 6.2) to the peer.")

(defun keep-hello-bytes (progress payload)
  "Add PAYLOAD, one record's worth of handshake bytes, to what has been kept of
the ClientHello. Kept as one growable vector so the transcript can be given the
message whole rather than in the pieces the network happened to deliver it.

The buffer grows geometrically and in place: a peer dribbling a 16 MiB hello in
16 KiB records would otherwise cost a full copy of everything kept so far per
record, which is quadratic in what the peer chose to send."
  (let* ((old (tls-server-progress-hello progress))
         (at (if old (length old) 0))
         (total (+ at (length payload))))
    (when (> total +tls-max-client-hello+)
      (error "ClientHello of ~D bytes exceeds the ~D byte limit"
             total +tls-max-client-hello+))
    (let ((new (if (and old (>= (length old) total))
                  ;; Room to spare in the existing vector: append in place.
                  (progn (setf (fill-pointer old) total) old)
                  (let ((grown (max total (if old (* 2 (length old)) 4096))))
                    (let ((v (make-array grown :element-type '(unsigned-byte 8)
                                         :adjustable t :fill-pointer total)))
                      (when old (replace v old :end1 at))
                      v)))))
      (replace new payload :start1 at)
      (setf (tls-server-progress-hello progress) new)
      new)))

(defun hello-bytes-so-far (progress record)
  "The handshake bytes to keep from RECORD, having checked that it is the sort of
record the ClientHello is allowed to arrive in."
  (unless (= (cl-ssl.record::tls-record-content-type record)
             cl-ssl.record::+content-handshake+)
    (error "Expected handshake record"))
  (let ((payload (cl-ssl.record::tls-record-payload record)))
    (unless payload
      (error "Failed to read ClientHello"))
    (when (= (aref payload 0) cl-ssl.handshake::+handshake-client-hello+)
      (keep-hello-bytes progress payload))))

(defun read-server-client-hello (ctx stream progress)
  "Read as much of the ClientHello as has arrived, and say how it went.
Returns :read once the hello is whole and accepted, :need-more when the peer
has not sent all of it, or :peer-gone when the connection ended first. The
transcript is only touched once the hello is whole, because the hash is over the
message and not over the pieces it arrived in."
  (let ((cl-ssl.record::*record-reader* (connection-record-reader ctx)))
    (loop
      (multiple-value-bind (record status) (cl-ssl.record::read-record
                                            (cl-ssl.record::active-record-reader)
                                            stream)
        (case status
          (:eof (return :peer-gone))
          (:starved (return :need-more))
          (:ok
           (let ((bytes (hello-bytes-so-far progress record)))
             (unless (whole-client-hello-p bytes)
               (return :need-more))
             (accept-client-hello (tls-context-handshake-state ctx) ctx bytes
                                  (subseq bytes 4))
             (return :read))))))))

(defun tls13-send-server-flight (stream hs-state ctx)
  "Everything the server sends before it waits: the plaintext flight, the
encrypted one, and the snapshot of the transcript through our Finished.
Nothing in here reads from the stream, so it runs to completion or not at all,
which is what lets it be a single resumable step."
  ;; 1. The ClientHello is read by the caller, so we start at the point
  ;; where the transcript already holds it.
  (tls13-server-maybe-hrr stream hs-state ctx)
  ;; 2-3. Key agreement, then the plaintext ServerHello flight.
  (tls13-server-key-exchange hs-state)
  (tls13-send-server-hello stream hs-state)
  ;; 4. Handshake traffic keys protect everything from here on.
  (tls13-derive-handshake-keys hs-state)
  ;; 5-8. Our encrypted flight: EE, optional CertificateRequest, Certificate,
  ;; CertificateVerify, Finished.  With PSK resumption the certificate
  ;; messages are omitted (RFC 8446 4.2.11); OpenSSL's client rejects a
  ;; Certificate it did not ask for.
  (tls13-send-encrypted-extensions stream hs-state ctx)
  (unless (cl-ssl.handshake::handshake-state-tls13-psk-accepted hs-state)
    (tls13-maybe-request-client-cert stream hs-state ctx)
    (tls13-send-server-certificate stream hs-state ctx)
    (tls13-send-server-certificate-verify stream hs-state ctx))
  (tls13-send-server-finished stream hs-state)
  ;; 9. Application secrets are derived from the transcript through our
  ;; Finished, so snapshot the hash before reading anything else.
  (let ((hash (copy-seq
               (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))))
    (setf (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin hs-state)
          hash)
    (setf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state) 0)
    hash))

(defun tls13-client-flight-step (step stream hs-state ctx)
  "Run the STEPth read of the client's flight.
One client message per step, because a client sends its messages one at a time
and each is checked before the next is looked for. A step that has nothing to
do because we did not ask for client authentication returns without reading."
  (case step
    (0 (tls13-read-client-certificate stream hs-state ctx))
    (1 (tls13-read-client-certificate-verify stream hs-state))
    (2 (tls13-read-client-finished stream hs-state ctx))))

(defun tls13-finish-app-keys (ctx hs-state after-finished-hash)
  "Application traffic keys, and encryption is now live."
  (tls13-switch-to-app-keys hs-state after-finished-hash)
  (setf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state) 0)
  (setf (tls-context-write-state ctx) :tls13)
  (setf (tls-context-read-state ctx) :tls13))

(defun tls-server-handshake-step (ctx stream)
  "One resumable step of a server handshake, of whichever version the peer's
ClientHello asks for. Returns :done, :starved when the peer has not sent enough
yet, or :peer-gone when the connection ended first.

The ClientHello is read here rather than by the caller, because a step that
started after it would only help a caller who could already wait for it."
  (block step
    (unless (tls-context-handshake-state ctx)
      ;; A caller on an event loop has a context and a connection and nothing
      ;; else, so the state a handshake runs in is made here rather than asked
      ;; for. One context per connection, and the state is per handshake, so a
      ;; context reused for a second connection starts this one from scratch.
      (setf (tls-context-handshake-state ctx)
            (cl-ssl.handshake::init-handshake-state)))
    ;; Which end of the connection we are, for DERIVE-KEYS to send the right
    ;; keys to each side. TLS-HANDSHAKE sets this for a caller that can wait,
    ;; and the TLS 1.3 step sets it for itself, but nothing set it here, so a
    ;; stepped TLS 1.2 handshake wrote with the client's keys and read with the
    ;; server's - the reverse of both - and the client's Finished did not
    ;; decrypt. The field is named for 1.3 and is not about 1.3.
    (setf (cl-ssl.handshake::handshake-state-tls13-is-server
           (tls-context-handshake-state ctx))
          t)
    (let ((progress (tls-server-progress-of ctx)))
      (when (eq (tls-server-progress-phase progress) :client-hello)
        (ecase (read-server-client-hello ctx stream progress)
          (:peer-gone (return-from step :peer-gone))
          (:need-more (return-from step :starved))
          (:read (setf (tls-server-progress-phase progress) :server-flight)))))
    ;; The ClientHello says which version this is, and the two have different
    ;; flights, so the rest of the step follows the hello rather than the
    ;; context's own list of what it would accept.
    (if (tls13-version-p ctx)
        (tls13-server-handshake-step ctx stream)
        (tls12-server-handshake-step ctx stream))))

(defun tls13-version-p (ctx)
  "True when the ClientHello has settled the handshake on TLS 1.3."
  (= #x0304 (cl-ssl.handshake::handshake-state-version
             (tls-context-handshake-state ctx))))

(defun tls13-one-client-message (step stream hs-state ctx)
  "Read the STEPth message of the client flight, or say why we cannot yet.
Returns :read, :need-more when the peer has not sent it all, or :peer-gone.
Nothing is recorded for a message that did not arrive, so the same step can be
run again from the beginning when the rest of it does, and the record reader is
the connection's own so the part of a record that did arrive is kept."
  (let ((cl-ssl.record::*record-reader* (connection-record-reader ctx)))
    (handler-case
        (progn
          (tls13-client-flight-step step stream hs-state ctx)
          :read)
      (cl-ssl::tls-need-more-input () :need-more)
      (cl-ssl::tls-peer-closed () :peer-gone))))

(defun tls13-client-flight-complete-p (progress ctx hs-state)
  "True once every client message has been read, with the application keys in
hand. RFC 8446 4.4.4: the client is done when its Finished has been read."
  (when (>= (tls-server-progress-client-step progress) 3)
    (tls13-finish-app-keys ctx hs-state
                           (tls-server-progress-after-finished-hash progress))
    t))

(defun tls13-server-handshake-step (ctx stream)
  "One resumable step of the server-side TLS 1.3 handshake (RFC 8446).
Returns :done when the client flight has been read, :starved when the peer has
not sent enough yet, or :peer-gone when the connection ended, having recorded on
the context everything it needs to carry on.

The step is where the peer stopped talking, not where the code happens to be
written: the whole server flight is one step because none of it reads, and each
client message is its own step because each is a read that can come up short. A
caller that cannot wait calls this again when its stream has more in it; a caller
that can simply keeps calling it."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (progress (tls-server-progress-of ctx)))
    (setf (cl-ssl.handshake::handshake-state-tls13-is-server hs-state) t)
    (loop
      (ecase (tls-server-progress-phase progress)
        (:server-flight
         (setf (tls-server-progress-after-finished-hash progress)
               (tls13-send-server-flight stream hs-state ctx))
         (setf (tls-server-progress-phase progress)
               (if (cl-ssl.handshake::handshake-state-tls13-early-data-accepted
                    hs-state)
                   :early-data
                   :client-flight)
               (tls-server-progress-client-step progress) 0))
        (:early-data
         (let ((cl-ssl.record::*record-reader* (connection-record-reader ctx)))
           (handler-case
               (progn
                 (tls13-read-client-early-data stream hs-state ctx)
                 (setf (tls-server-progress-phase progress) :client-flight
                       (tls-server-progress-client-step progress) 0))
             (cl-ssl::tls-need-more-input () (return :starved))
             (cl-ssl::tls-peer-closed () (return :peer-gone)))))
        (:client-flight
         (ecase (tls13-one-client-message (tls-server-progress-client-step progress)
                                          stream hs-state ctx)
           ;; A peer that has gone is not a peer that is slow: a caller on an
           ;; event loop closes the connection instead of waiting on it.
           (:peer-gone (return :peer-gone))
           (:need-more (return :starved))
           (:read
            (incf (tls-server-progress-client-step progress))
            (when (tls13-client-flight-complete-p progress ctx hs-state)
              (setf (tls-server-progress-phase progress) :done)))))
        (:done (return :done)))
      (when (eq (tls-server-progress-phase progress) :done)
        (return :done)))))

(defun tls12-send-server-flight (stream hs-state ctx)
  "Everything a TLS 1.2 server sends before it waits: ServerHello, Certificate,
ServerKeyExchange when the suite needs one, and ServerHelloDone.

Nothing in here reads, so it runs to completion or not at all, which is what
lets it be one resumable step. The RSA case also needs the private key on the
handshake state, because the key exchange decrypts with it rather than
agreeing on it."
  (let ((cipher-suite (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
    (when (and (rsa-cipher-suite-p cipher-suite) (tls-context-private-key ctx))
      (setf (cl-ssl.handshake::handshake-state-private-key hs-state)
            (tls-context-private-key ctx)))
    (send-server-hello-and-certificates stream hs-state ctx cipher-suite)))

(defun tls12-derive-keys (progress hs-state ctx)
  "Turn the peer's key exchange into the master secret, and record it.

This is a step of its own even though it reads nothing, because the read that
follows it is the peer's Finished: a step that derived and then ran out of
bytes would have to derive again on the next turn, and deriving is not a
function of nothing."
  (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
        (client-pre-master-secret hs-state
                                  (cl-ssl.handshake::handshake-state-cipher-suite
                                   hs-state)
                                  (tls-server-progress-key-exchange progress)))
  (setf (cl-ssl.handshake::handshake-state-master-secret hs-state)
        (derive-keys hs-state
                     (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                     (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                     ctx
                     (cl-ssl.handshake::handshake-state-version hs-state))))

(defun tls12-client-flight-step (step stream hs-state ctx progress)
  "Do the STEPth thing of the client flight, reading the peer's messages in the
order RFC 5246 7.3 puts them: key exchange, ChangeCipherSpec, then a Finished
that arrives encrypted. The ChangeCipherSpec is a step of its own because it is a
message of its own, and a step that had read it and run out of bytes before the
Finished would read it a second time on the next turn."
  (case step
    (0 (setf (tls-server-progress-key-exchange progress)
             (read-client-key-exchange stream hs-state)))
    (1 (read-client-changespec stream))
    (2 (tls12-derive-keys progress hs-state ctx))
    (3 (verify-finished-message
        stream hs-state ctx
        (cl-ssl.handshake::handshake-state-master-secret hs-state)
        "client finished"
        (cl-ssl.handshake::handshake-state-version hs-state)))))

(defun tls12-client-flight-complete-p (progress)
  "True once the peer\'s Finished has been read, at which point we owe it our
own ChangeCipherSpec and Finished."
  (>= (tls-server-progress-client-step progress) 4))

(defun tls12-one-client-message (step stream hs-state ctx progress)
  "Run one step of the TLS 1.2 client flight, or say why we cannot yet.
Returns :read, :need-more when the peer has not sent it all, or :peer-gone.
Nothing is recorded for a step that did not finish, so the same step runs again
from the beginning, and the record reader is the connection\'s own so the part of
a record that did arrive is kept rather than lost."
  (let ((cl-ssl.record::*record-reader* (connection-record-reader ctx)))
    (handler-case
        (progn
          (tls12-client-flight-step step stream hs-state ctx progress)
          :read)
      (cl-ssl::tls-need-more-input () :need-more)
      (cl-ssl::tls-peer-closed () :peer-gone))))

(defun tls12-server-handshake-step (ctx stream)
  "One resumable step of the server-side TLS 1.2 handshake (RFC 5246).
Returns :done when the client flight has been read and our own Finished has
gone out, :starved when the peer has not sent enough yet, or :peer-gone when the
connection ended.

The step is where the peer stopped talking, not where the code is written, and
that is the same rule the TLS 1.3 step follows. Here the whole server flight is
one step because none of it reads, and each client message is its own step
because each can arrive in pieces. Between them sits the key derivation, which
reads nothing and is still a step: it is what the Finished depends on, and it
must not be repeated when the Finished does not arrive."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (progress (tls-server-progress-of ctx)))
    (loop
      (ecase (tls-server-progress-phase progress)
        (:server-flight
         (tls12-send-server-flight stream hs-state ctx)
         (setf (tls-server-progress-phase progress) :client-flight
               (tls-server-progress-client-step progress) 0))
        (:client-flight
         (ecase (tls12-one-client-message (tls-server-progress-client-step progress)
                                          stream hs-state ctx progress)
           (:peer-gone (return :peer-gone))
           (:need-more (return :starved))
           (:read
            (incf (tls-server-progress-client-step progress))
            (when (tls12-client-flight-complete-p progress)
              ;; Our own flight: ChangeCipherSpec then an encrypted Finished.
              ;; Both are writes, so both go out in this turn.
              (send-server-finished stream hs-state ctx
                                    (cl-ssl.handshake::handshake-state-version
                                     hs-state))
              (setf (tls-server-progress-phase progress) :done)))))
        (:done (return :done)))
      (when (eq (tls-server-progress-phase progress) :done)
        (return :done)))))

(defun tls13-server-handshake (ctx stream)
  "Perform server-side TLS 1.3 handshake (RFC 8446), waiting for each message.
The work is done by tls13-server-handshake-step, one resumable step at a time;
this is that loop for a caller with nothing better to do than wait. A caller on
an event loop calls the step function directly and comes back when its stream
has more in it, which is the same conversation with the peer spread over
several turns."
  ;; The ClientHello has already been read by the caller, so this handshake
  ;; starts at the flight, and it starts again from scratch for each connection
  ;; a context serves in turn.
  (reset-server-progress ctx :server-flight)
  (loop
    (case (tls13-server-handshake-step ctx stream)
      (:done (return ctx))
      ;; Blocking here is pointless: the peer will not send the rest.
      (:peer-gone (cl-ssl::peer-closed "TLS 1.3 handshake")))))

(defun check-client-certificate-context (cert-payload req-ctx)
  "Check the client echoed our CertificateRequest context verbatim, and return
the offset just past it. RFC 8446 4.4.2 requires an exact match."
  (let ((ctx-len (aref cert-payload 0)))
    (unless (= ctx-len (length req-ctx))
      (error "Client certificate request context length mismatch"))
    (dotimes (i ctx-len)
      (unless (= (aref cert-payload (+ 1 i)) (aref req-ctx i))
        (error "Client certificate request context mismatch")))
    (1+ ctx-len)))

(defun process-client-certificate (cert-payload req-ctx ctx)
  "Parse a TLS 1.3 client Certificate message body and verify it.
CERT-PAYLOAD is the message without the handshake header:
request_context_len(1) + context + cert_list_len(3) + entries.
The echoed context must match REQ-CTX. An empty certificate list is
allowed unless verify-mode is :fail-if-no-peer-cert."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (pos (check-client-certificate-context cert-payload req-ctx)))
    (when (> (length cert-payload) (+ pos 2))
      (multiple-value-bind (certs ignored)
          (tls13-parse-certificate-chain cert-payload pos nil)
        (declare (ignore ignored))
        (if (null certs)
            ;; An empty list means the client declined to authenticate.
            (when (eq (tls-context-verify-mode ctx) :fail-if-no-peer-cert)
              (error "Client did not provide a required certificate"))
            (progn
              (tls13-verify-peer-chain certs ctx)
              (setf (cl-ssl.handshake::handshake-state-client-key-pub hs-state)
                    (tls13-certificate-key-bytes (first certs)))))))))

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
         ;; resumption_master_secret covers ClientHello...client Finished
         (rms (cl-ssl.crypto:tls13-resumption-master-secret
               (cl-ssl.handshake::handshake-state-tls13-master-secret hs-state)
               (or (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin
                    hs-state)
                   (cl-ssl.handshake::handshake-state-tls13-transcript-hash
                    hs-state))
               hash-type))
         (psk (cl-ssl.crypto:tls13-resumption-psk rms nonce hash-type))
         (max-early-data (tls-context-max-early-data ctx))
         (extensions
           (when (and max-early-data (plusp max-early-data))
             (cl-ssl.handshake::encode-extension
              cl-ssl.handshake::+ext-early-data+
              (vector (ldb (byte 8 24) max-early-data)
                      (ldb (byte 8 16) max-early-data)
                      (ldb (byte 8 8) max-early-data)
                      (ldb (byte 8 0) max-early-data))))))
    (tls13-send-record
     (tls-context-stream ctx) hs-state cl-ssl.record::+content-handshake+
     (cl-ssl.handshake::encode-new-session-ticket
      ticket lifetime age-add nonce extensions)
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
                    ;; When this ticket may stop being honored. The accept
                    ;; path checks it: a ticket with no stamp here is
                    ;; unexpirable, which is how replays lived forever.
                    :issue-time (get-universal-time)
                    :max-early-data max-early-data
                    :early-data-used nil
                    :cipher-suite
                    (cl-ssl.handshake::handshake-state-cipher-suite hs-state))))))
    ticket))

(defun tls13-resumption-psk-for (hs-state nst)
  "The resumption PSK a NewSessionTicket implies: the same one the server
derived, from the resumption master secret over the transcript through the
client Finished and the ticket's own nonce."
  (let ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)))
    (cl-ssl.crypto:tls13-resumption-psk
     (cl-ssl.crypto:tls13-resumption-master-secret
      (cl-ssl.handshake::handshake-state-tls13-master-secret hs-state)
      (or (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin hs-state)
          (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))
      hash-type)
     (getf nst :nonce)
     hash-type)))

(defun tls13-store-resumption-session (ctx hs-state nst)
  "Keep the resumption PSK client-side, keyed by ticket, for a later attempt.
The same entry shape the server caches, so both sides read one record."
  (let ((psk (tls13-resumption-psk-for hs-state nst))
        (cache (tls-context-session-cache ctx)))
    (when cache
      (bordeaux-threads:with-lock-held ((tls-context-session-cache-lock ctx))
        (setf (gethash (bytes->hex-string (getf nst :ticket)) cache)
              (list :lifetime (getf nst :lifetime)
                    :age-add (getf nst :age-add)
                    :nonce (getf nst :nonce)
                    :psk psk
                    :issue-time (get-universal-time)
                    :max-early-data (getf nst :early-data-max)
                    :cipher-suite
                    (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))))))

(defun tls13-recv-new-session-ticket (ctx)
  "Read one post-handshake NewSessionTicket and store it in the context
session cache. Returns the ticket bytes or NIL if the record was not a
handshake message carrying a ticket."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (read-keys (multiple-value-list (tls13-app-read-keys hs-state))))
    (destructuring-bind (key iv) read-keys
      (multiple-value-bind (ct plaintext)
          (cl-ssl.crypto:tls13-record-decrypt
           key iv
           (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state)
           (cl-ssl.record::tls-record-payload
            (or (cl-ssl.record::decode-record (tls-context-stream ctx))
                (error "No record for session ticket")))
           (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
        (when (and (= ct cl-ssl.record::+content-handshake+)
                   (= (aref plaintext 0) cl-ssl.handshake::+handshake-new-session-ticket+))
          (incf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state))
          (let ((nst (cl-ssl.handshake::decode-new-session-ticket
                      (subseq plaintext 4))))
            (tls13-store-resumption-session ctx hs-state nst)
            (getf nst :ticket)))))))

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
                :max-early-data (getf entry :max-early-data)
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

(defun tls13-client-key-agreement (hs-state)
  "Agree the shared secret with our private key for the group the server
selected. Fails if the server picked a group we offered no share for."
  (let* ((selected (cl-ssl.handshake::handshake-state-tls13-selected-group hs-state))
         (priv-entry (assoc selected
                            (cl-ssl.handshake::handshake-state-tls13-key-share-private
                             hs-state)
                            :test #'=))
         (peer-share (cl-ssl.handshake::handshake-state-tls13-peer-key-share hs-state)))
    (unless priv-entry
      (error "Server selected group ~A for which we sent no share" selected))
    (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
          (if (= selected cl-ssl.handshake::+group-x25519mlkem768+)
              (cl-ssl.crypto:x25519mlkem768-decapsulate
               (cdr priv-entry) peer-share)
              (cl-ssl.crypto:ecdh-agree
               (cdr priv-entry) peer-share
               (tls13-group-keyword selected)))))
)

(defun tls13-find-extension-value (payload type)
  "The value of extension TYPE in an EncryptedExtensions body, or NIL."
  (when (>= (length payload) 2)
    (let* ((end (min (+ 2 (cl-ssl.handshake::%be16 payload 0))
                     (length payload)))
           (pos 2))
      (loop while (< pos end)
            do (when (> (+ pos 4) end)
                 (return nil))
               (let ((ext-type (cl-ssl.handshake::%be16 payload pos))
                     (len (cl-ssl.handshake::%be16 payload (+ pos 2))))
                 (when (= ext-type type)
                   (return-from tls13-find-extension-value
                     (subseq payload (+ pos 4)
                             (min (+ pos 4 len) end))))
                 (incf pos (+ 4 len))))
      nil)))

(defun tls13-note-ech-retry-configs (hs-state ee-payload)
  "Record retry configurations from an EncryptedExtensions body, or reject
an ECH extension the server was not allowed to send."
  (let ((ech-data (tls13-find-extension-value
                   ee-payload
                   cl-ssl.handshake::+ext-encrypted-client-hello+)))
    (cond
      ((and ech-data
            (cl-ssl.handshake::handshake-state-ech-rejected-p hs-state))
       ;; Parse now, but do not act on these until the certificate has
       ;; authenticated the public name.  The completion step puts them on
       ;; TLS-ECH-REJECTED.
       (setf (cl-ssl.handshake::handshake-state-ech-retry-configs hs-state)
             (cl-ssl.ech:parse-ech-config-list ech-data)))
      ((and ech-data
            (cl-ssl.handshake::handshake-state-ech-offered-p hs-state))
       ;; RFC 9849 Section 5: retry_configs is valid only when the server
       ;; used ClientHelloOuter.
       (error "ECH: retry_configs in an accepted handshake")))))

(defun tls13-client-read-encrypted-extensions (stream hs-state ctx)
  "EncryptedExtensions, which may carry the ALPN selection and, after an
ECH rejection, the server's retry configurations."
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
                (first (getf exts :alpn))))
        (when (cl-ssl.handshake::handshake-state-tls13-early-data-offered
               hs-state)
          (if (getf exts :early-data)
              (progn
                (setf (cl-ssl.handshake::handshake-state-tls13-early-data-accepted
                       hs-state)
                      t
                      (tls-context-early-data-status ctx) 2))
              (setf (cl-ssl.handshake::handshake-state-tls13-early-data-accepted
                     hs-state)
                    nil
                    (tls-context-early-data-status ctx) 1)))
        (tls13-note-ech-retry-configs hs-state ee-payload)))))

(defun tls13-client-maybe-read-cert-request (stream hs-state)
  "Read an optional CertificateRequest. It arrives right after
EncryptedExtensions, so the next message is peeked at first."
  ;; peek: anything that is not a request stays in the buffer for the
  ;; regular flow
  (when (= (tls13-peek-handshake-type stream hs-state)
           cl-ssl.handshake::+handshake-certificate-request+)
    (setf (cl-ssl.handshake::handshake-state-tls13-cert-request-context
           hs-state)
          (cl-ssl.handshake::decode-certificate-request
           (tls13-recv-handshake-message
            stream hs-state cl-ssl.handshake::+handshake-certificate-request+))))
)

(defun tls13-client-verify-certificate-verify (stream hs-state)
  "Check the server CertificateVerify. Its signature covers the transcript
NOT including this message, so the hash is captured before receiving it."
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
)

(defun tls13-client-verify-server-finished (stream hs-state)
  "Check server Finished before the transcript is updated with it."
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
)

(defun tls13-client-send-certificate (stream hs-state ctx)
  "Answer a CertificateRequest with our Certificate and CertificateVerify
before our Finished. The signature uses the CLIENT context string and
covers the transcript through our Certificate."
    (when (cl-ssl.handshake::handshake-state-tls13-cert-request-context hs-state)
      (unless (tls-context-certificate ctx)
        (error "Server requested a certificate but none is loaded"))
      ;; Certificate with echoed request context
      (tls13-send-handshake-message
       stream hs-state
       (cl-ssl.handshake::encode-tls13-certificate
        (or (tls-context-certificate-chain ctx)
            (list (tls-context-certificate ctx)))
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
)

(defun tls13-client-send-finished (stream hs-state)
  "Finished under the client handshake traffic secret."
    (let ((verify-data (tls13-compute-finished
                        hs-state
                        (cl-ssl.handshake::handshake-state-tls13-c-hs-traffic-secret hs-state))))
      (tls13-send-handshake-message stream hs-state
                                    (cl-ssl.handshake::encode-finished verify-data)))
)

(defun tls13-client-handshake (ctx stream)
  "Perform client-side TLS 1.3 handshake (RFC 8446). One step per flight.
On entry the transcript already holds our ClientHello and the server hello
has been read and appended."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (setf (cl-ssl.handshake::handshake-state-tls13-is-server hs-state) nil)
    (setf (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)
          (tls13-suite-hash-type (cl-ssl.handshake::handshake-state-cipher-suite hs-state)))
    (tls13-recompute-transcript hs-state)
    (tls13-client-key-agreement hs-state)
    ;; Handshake traffic keys protect everything the server sends from here on.
    (tls13-derive-handshake-keys hs-state)
    (tls13-client-read-encrypted-extensions stream hs-state ctx)
    (tls13-client-maybe-read-cert-request stream hs-state)
    ;; The server Certificate and CertificateVerify are verified like TLS 1.2,
    ;; unless PSK resumption skipped them (RFC 8446 4.2.11).
    (unless (and (cl-ssl.handshake::handshake-state-tls13-psk-accepted hs-state)
                 (null (cl-ssl.handshake::handshake-state-tls13-cert-request-context
                        hs-state)))
      (process-tls13-certificate
       (tls13-recv-handshake-message stream hs-state
                                     cl-ssl.handshake::+handshake-certificate+)
       hs-state ctx)
      (tls13-client-verify-certificate-verify stream hs-state))
    (tls13-client-verify-server-finished stream hs-state)
    ;; Application secrets are derived from the transcript through the server
    ;; Finished, which must NOT include our own Finished (RFC 8446 7.1).
    (let ((th-after-sfin (copy-seq
                          (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state))))
      (setf (cl-ssl.handshake::handshake-state-tls13-th-after-server-fin hs-state)
            th-after-sfin)
      (tls13-client-send-certificate stream hs-state ctx)
      (tls13-client-send-finished stream hs-state)
      (setf (cl-ssl.handshake::handshake-state-tls13-th-after-client-fin hs-state)
            (copy-seq
             (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)))
      (tls13-switch-to-app-keys hs-state th-after-sfin))
    (setf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state) 0)
    (setf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state) 0)
    (setf (tls-context-write-state ctx) :tls13)
    (setf (tls-context-read-state ctx) :tls13)
    ctx))

(defun tls13-cert-stapled-ocsp (payload pos exts-len)
  "The OCSP response stapled in a CertificateEntry's extensions, or NIL.
The extensions are a u16-length vector of TLVs, and status_request there is
type(2) + length(2) + CertificateStatus, whose OCSPResponse is itself
length-prefixed by three bytes (RFC 8446 4.4.2.1)."
  (let ((end (+ pos exts-len)))
    (loop while (< pos end) do
      (let ((type (cl-ssl.handshake::%be16 payload pos))
            (len (cl-ssl.handshake::%be16 payload (+ pos 2))))
        (when (and (= type cl-ssl.handshake::+ext-status-request+) (>= len 4))
          (return (subseq payload (+ pos 7) (+ pos 4 len))))
        (incf pos (+ 4 len))))))

(defun tls13-parse-certificate-chain (cert-payload pos hs-state)
  "Parse the certificate_list of a TLS 1.3 Certificate message.
Returns (values certs end): CERTS is the chain leaf first, END the offset just
past the list. Each entry's per-certificate extensions are scanned for a
stapled OCSP response, recorded in HS-STATE when that is non-nil; a client
never staples one, so it passes NIL."
  (let* ((chain-len (cl-ssl.handshake::%be24 cert-payload pos))
         (chain-end (+ pos 3 chain-len))
         (certs nil))
    (incf pos 3)
    (loop while (< pos chain-end) do
      (let* ((cert-len (cl-ssl.handshake::%be24 cert-payload pos))
             (der (subseq cert-payload (+ pos 3) (+ pos 3 cert-len)))
             (exts-pos (+ pos 3 cert-len))
             (exts-len (cl-ssl.handshake::%be16 cert-payload exts-pos)))
        (let ((stapled (tls13-cert-stapled-ocsp cert-payload (+ exts-pos 2)
                                                 exts-len)))
          (when (and stapled hs-state)
            (setf (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)
                  stapled)))
        (setf pos (+ exts-pos 2 exts-len))
        (push (cl-ssl.x509:parse-certificate der) certs)))
    (values (nreverse certs) chain-end)))

(defun tls13-verify-peer-chain (certs ctx &optional hostname)
  "Check a peer chain against the configured trust store, in :peer mode.
HOSTNAME, when given, is carried into the chain check for stacks that verify
the name as part of building the path. A client certificate gets no name."
  (when (eq (tls-context-verify-mode ctx) :peer)
    (let ((ca-store (tls-context-ca-certificates ctx)))
      (unless ca-store
        (error "No CA certificates loaded for verification"))
      (cl-ssl.x509:verify-certificate-chain certs ca-store
                                           :verify-hostname nil
                                           :hostname hostname))))

(defun tls13-certificate-key-bytes (cert)
  "The certificate's public key as the verifier wants it: an RSA key parsed
into modulus and exponent, anything else as its raw key bytes."
  (let* ((pub-info (cl-ssl.x509:x509-certificate-public-key cert))
         (key-bytes (if (listp pub-info) (getf pub-info :key-bytes) pub-info)))
    (if (eq (cl-ssl.x509:public-key-type pub-info) :rsa)
        (cl-ssl.x509:parse-rsa-public-key key-bytes)
        key-bytes)))

(defun tls13-verify-peer-certificate (leaf certs hs-state ctx)
  "Record the server certificate, check the hostname and the chain, and
extract the public key that CertificateVerify has to verify against."
  (setf (cl-ssl.handshake::handshake-state-server-certificate hs-state) leaf)
  (when (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)
    (setf (tls-context-peer-ocsp-response ctx)
          (cl-ssl.handshake::handshake-state-tls13-stapled-ocsp hs-state)))
  (when (and (cl-ssl.handshake::handshake-state-hostname hs-state)
             (member (tls-context-verify-mode ctx)
                     '(:peer :fail-if-no-peer-cert)))
    (unless (cl-ssl.x509:verify-hostname
             leaf
             (cl-ssl.handshake::handshake-state-hostname hs-state))
      (error "Certificate hostname verification failed for ~A"
             (cl-ssl.handshake::handshake-state-hostname hs-state))))
  (tls13-verify-peer-chain certs ctx)
  (setf (cl-ssl.handshake::handshake-state-server-key-pub hs-state)
        (tls13-certificate-key-bytes leaf)))

(defun process-tls13-certificate (cert-payload hs-state ctx)
  "Parse TLS 1.3 Certificate message payload (without header) and verify.
Format: request_context_len(1) + context + certs_len(3) + entries."
  (multiple-value-bind (certs ignored)
      (tls13-parse-certificate-chain cert-payload
                                     (1+ (aref cert-payload 0))
                                     hs-state)
    (declare (ignore ignored))
    (when certs
      (tls13-verify-peer-certificate (first certs) certs hs-state ctx))))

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

(defun tls-receive-application-data-step (ctx)
  "Read one application record if a whole one has arrived, and say what it was.
Returns (values plaintext status), where STATUS is :ok with the plaintext,
:starved when the peer has not sent the record in full yet, or :eof when the
connection ended. A record that is part way through is kept on the connection's
reader, so the next call finishes it rather than starting it again.

This is the data phase's counterpart to TLS-SERVER-HANDSHAKE-STEP: a caller on
an event loop calls it when its stream has grown, and gets on with something
else while the peer is still talking."
  (let ((cl-ssl.record::*record-reader* (connection-record-reader ctx)))
    (handler-case
        (let ((data (tls-receive-application-data ctx)))
          (if data (values data :ok) (values nil :eof)))
      (cl-ssl::tls-need-more-input () (values nil :starved))
      (cl-ssl::tls-peer-closed () (values nil :eof)))))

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
  "Decrypt received record. Returns (values plaintext content-type) - the
content type is the inner one for TLS 1.3, which hides it inside the
encryption, and the outer one otherwise. Callers in single-value position
see only the plaintext, as before. Returns NIL plaintext when there are no
read keys yet (pre-keys passthrough, with the outer type)."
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
                  (when plaintext
                    (incf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state))
                    (values plaintext ct)))))))
        ;; TLS 1.2 and earlier
        (let ((read-state (tls-context-read-state ctx)))
          (if read-state
              (let* ((version (cl-ssl.handshake::handshake-state-version hs-state)))
                (values (cl-ssl.crypto:record-decrypt
                         (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                         read-state
                         (cl-ssl.record::tls-record-content-type record)
                         (cl-ssl.record::tls-record-payload record)
                         version)
                        (cl-ssl.record::tls-record-content-type record)))
              (values (cl-ssl.record::tls-record-payload record)
                      (cl-ssl.record::tls-record-content-type record)))))))

(defun %tls-send-alert (ctx level description)
  "Send one alert at LEVEL (1 warning, 2 fatal) with DESCRIPTION."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (version (if hs-state
                      (cl-ssl.handshake::handshake-state-version hs-state)
                      #x0303))
         (alert (vector level description)))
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
      ;; Plaintext alert for pre-TLS 1.3 or unencrypted state
      (t
       (send-record (tls-context-stream ctx) alert
                    :content-type cl-ssl.record::+content-alert+
                    :version version)))))

(defun tls-close (ctx)
  "Close TLS connection by sending close_notify alert."
  (%tls-send-alert ctx 1 0))

(defun tls-get-alpn (ctx)
  "Get negotiated ALPN protocol."
  (tls-context-negotiated-alpn ctx))

(defun %tls13-app-key-iv (hs-state secret)
  "The KEY and IV that SECRET implies for this connection's cipher suite."
  (let* ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (suite (cl-ssl.handshake::handshake-state-cipher-suite hs-state))
         (key-len (tls13-suite-key-length suite hash-type)))
    (values (cl-ssl.crypto:tls13-derive-traffic-key secret hash-type key-len)
            (cl-ssl.crypto:tls13-derive-traffic-iv secret hash-type))))

(defun %tls13-next-app-secret (secret hash-type)
  "The next application traffic secret after SECRET.

RFC 8446 7.2: application_traffic_secret_N+1 =
HKDF-Expand-Label(secret_N, \"tls13 upd\", \"\", Hash.length). The context
is empty, not the running transcript, and tls13-expand-secret prefixes the
label with \"tls13 \" itself, so the label here is just \"upd\"."
  (cl-ssl.crypto:tls13-derive-traffic-secret secret "upd" "" hash-type))

(defun %tls13-rotate-own-keys (ctx)
  "Advance our own application traffic keys one step, for a KeyUpdate we send.
Stores the new secret so a second KeyUpdate advances again instead of
repeating keys, and resets the write sequence number."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (is-server (cl-ssl.handshake::handshake-state-tls13-is-server hs-state))
         (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (old (if is-server
                  (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret
                   hs-state)
                  (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret
                   hs-state))))
    (unless old
      (error "TLS 1.3 KeyUpdate before application keys were derived"))
    (let ((new (%tls13-next-app-secret old hash-type)))
      (multiple-value-bind (key iv) (%tls13-app-key-iv hs-state new)
        (if is-server
            (setf (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret
                   hs-state) new
                  (cl-ssl.handshake::handshake-state-tls13-server-app-key
                   hs-state) key
                  (cl-ssl.handshake::handshake-state-tls13-server-app-iv
                   hs-state) iv)
            (setf (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret
                   hs-state) new
                  (cl-ssl.handshake::handshake-state-tls13-client-app-key
                   hs-state) key
                  (cl-ssl.handshake::handshake-state-tls13-client-app-iv
                   hs-state) iv))
        (setf (cl-ssl.handshake::handshake-state-tls13-app-write-seq hs-state) 0)
        new))))

(defun %tls13-rotate-peer-keys (ctx)
  "Advance the keys we read with, for a KeyUpdate the peer sent. The secret
rotated is the peer's write secret, which is the one our role does not own,
and the read sequence number restarts under it."
  (let* ((hs-state (tls-context-handshake-state ctx))
         (is-server (cl-ssl.handshake::handshake-state-tls13-is-server hs-state))
         (hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state))
         (old (if is-server
                  (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret
                   hs-state)
                  (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret
                   hs-state))))
    (unless old
      (error "TLS 1.3 KeyUpdate before application keys were derived"))
    (let ((new (%tls13-next-app-secret old hash-type)))
      (multiple-value-bind (key iv) (%tls13-app-key-iv hs-state new)
        (if is-server
            (setf (cl-ssl.handshake::handshake-state-tls13-c-ap-traffic-secret
                   hs-state) new
                  (cl-ssl.handshake::handshake-state-tls13-client-app-key
                   hs-state) key
                  (cl-ssl.handshake::handshake-state-tls13-client-app-iv
                   hs-state) iv)
            (setf (cl-ssl.handshake::handshake-state-tls13-s-ap-traffic-secret
                   hs-state) new
                  (cl-ssl.handshake::handshake-state-tls13-server-app-key
                   hs-state) key
                  (cl-ssl.handshake::handshake-state-tls13-server-app-iv
                   hs-state) iv))
        (setf (cl-ssl.handshake::handshake-state-tls13-app-read-seq hs-state) 0)
        new))))

(defun tls13-send-key-update (ctx &key request-update)
  "Send a KeyUpdate and switch our write keys (RFC 8446 Section 4.6.3).

The record goes out under the keys in force now and everything after it goes
out under the next ones, which is the order the peer reads them in. With
REQUEST-UPDATE the peer is asked to update too, and then it owes us one
answering KeyUpdate - which it sends only if it has not already sent one."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (unless (and hs-state
                 (= (cl-ssl.handshake::handshake-state-version hs-state) #x0304))
      (error "KeyUpdate needs a finished TLS 1.3 handshake"))
    (tls13-send-record
     (tls-context-stream ctx) hs-state cl-ssl.record::+content-handshake+
     (cl-ssl.handshake::encode-key-update (if request-update 1 0))
     :application)
    (%tls13-rotate-own-keys ctx)
    ctx))

(defun %tls13-answer-key-update-request-p (hs-state)
  "T when a peer's KeyUpdate asked for one and we have not answered yet.
RFC 8446 4.6.3: answer the first request, and only that one - answering every
request would have the two sides trade them forever."
  (not (cl-ssl.handshake::handshake-state-tls13-key-update-replied hs-state)))

(defun %tls13-apply-key-update (ctx body)
  "Rotate the keys we read with, for a KeyUpdate whose one-byte body is BODY,
answering the peer when it asked for an update and we have not answered yet.
Returns nothing."
  (%tls13-rotate-peer-keys ctx)
  (when (and (%tls13-answer-key-update-request-p
              (tls-context-handshake-state ctx))
             (= (and (plusp (length body)) (elt body 0))
                cl-ssl.handshake::+key-update-requested+))
    (setf (cl-ssl.handshake::handshake-state-tls13-key-update-replied
           (tls-context-handshake-state ctx))
          t)
    (tls13-send-key-update ctx)))

(defun %tls13-post-handshake (ctx plaintext)
  "Act on the post-handshake handshake messages in PLAINTEXT.

A KeyUpdate moves the read keys, so the records behind it decrypt again; that
is the only message acted on here. A NewSessionTicket is left for the
application to collect with tls13-recv-new-session-ticket: taking a ticket
nobody asked for is not this layer's call."
  (let ((pos 0)
        (total (length plaintext)))
    (loop while (< (+ pos 4) total)
          for type = (elt plaintext pos)
          for body-start = (+ pos 4)
          for size = (logior (ash (elt plaintext (1+ pos)) 16)
                             (ash (elt plaintext (+ pos 2)) 8)
                             (elt plaintext (+ pos 3)))
          do (when (and (= type cl-ssl.handshake::+handshake-key-update+)
                        (<= size (- total body-start)))
               (%tls13-apply-key-update ctx (subseq plaintext body-start
                                                        (+ body-start size))))
          do (incf pos (+ 4 size)))))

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

(defun %tls-alert-close-notify-p (payload)
  "True when the decrypted alert PAYLOAD is a close_notify, the peer's clean
shutdown signal. It is not an error: the peer is simply done."
  (and payload (>= (length payload) 2) (zerop (aref payload 1))))

(defun %tls-check-alert (payload)
  "Report the peer alert in PAYLOAD, unless it is a clean close_notify. A
close_notify means the peer finished normally, so NIL is returned and the
caller reports end of connection."
  (unless (%tls-alert-close-notify-p payload)
    (error "TLS alert: level=~A description=~A"
           (and payload (plusp (length payload)) (aref payload 0))
           (and payload (> (length payload) 1) (aref payload 1))))
  nil)

(defun %tls-application-record-plaintext (ctx record)
  "What the application makes of the application-data RECORD.

TLS 1.3 hides the real content type inside the encryption, so an outer
application_data record can carry an inner handshake message (NewSessionTicket,
KeyUpdate) or an alert. Handing those to the application as bytes would be a
confusion, not a delivery, so they are handled here instead: a KeyUpdate is
applied, an alert is reported, and a clean close_notify ends the connection.

Returns (values plaintext alert-p) for the caller to act on."
  (multiple-value-bind (plain inner-ct) (tls-decrypt ctx record)
    (unless plain
      (error "TLS record decryption failed"))
    (cond ((= inner-ct cl-ssl.record::+content-application-data+)
           (values plain nil))
          ((= inner-ct cl-ssl.record::+content-alert+)
           (%tls-check-alert plain)
           (values nil t))
          ((= inner-ct cl-ssl.record::+content-handshake+)
           (%tls13-post-handshake ctx plain)
           (values nil nil))
          (t (values nil nil)))))

(defun tls-receive-application-data (ctx &optional max-size)
  "Read one TLS record from the connection, decrypt it, and return
the plaintext. Returns NIL on clean close or alert. MAX-SIZE bounds the
plaintext returned; it is kept for callers that pass it, but a TLS record
cannot exceed +tls-max-record-payload+ anyway, so it never truncates.
Post-handshake handshake records are skipped, so the application never sees
a NewSessionTicket or KeyUpdate as if it were data."
  (declare (ignore max-size))
  (let ((record nil))
    ;; One record per iteration, never by recursion: a peer flooding handshake
    ;; records would otherwise grow the stack a frame per record.
    (loop
      (setf record (cl-ssl.record::decode-record (tls-context-stream ctx)))
      (unless record (return-from tls-receive-application-data nil))
      (let ((ct (cl-ssl.record::tls-record-content-type record)))
        (cond
          ;; Application data: deliver it only if the inner type agrees.
          ((= ct cl-ssl.record::+content-application-data+)
           (multiple-value-bind (plain alert-p)
               (%tls-application-record-plaintext ctx record)
             (cond (plain (return-from tls-receive-application-data plain))
                   (alert-p (return-from tls-receive-application-data nil)))))
          ;; Alert: report and return NIL
          ((= ct cl-ssl.record::+content-alert+)
           (%tls-check-alert (cl-ssl.record::tls-record-payload record))
           (return-from tls-receive-application-data nil))
          ;; Handshake during data phase (e.g., KeyUpdate, NST): skip and take
          ;; the next record above. The skip itself is unchanged - KeyUpdate is
          ;; still not applied (keys desync and the connection fails closed on
          ;; the next decrypt) and an NST here is still not stored (use
          ;; tls13-recv-new-session-ticket for that).
          ((= ct cl-ssl.record::+content-handshake+)
           nil)
          ;; Unknown: skip
          (t (return-from tls-receive-application-data nil)))))))
