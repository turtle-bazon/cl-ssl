(in-package #:cl-ssl.handshake)

;;; TLS handshake protocol (RFC 5246 Section 7)

;;; Handshake types
(defconstant +handshake-client-hello+       1)
(defconstant +handshake-server-hello+       2)
(defconstant +handshake-new-session-ticket+ 4)
(defconstant +handshake-end-of-early-data+ 5)
(defconstant +handshake-encrypted-extensions+ 8)
(defconstant +handshake-certificate+        11)
(defconstant +handshake-server-key-exchange+ 12)
(defconstant +handshake-certificate-request+ 13)
(defconstant +handshake-key-update+           24)
(defconstant +handshake-server-hello-done+  14)
(defconstant +handshake-certificate-verify+ 15)
(defconstant +handshake-client-key-exchange+ 16)
(defconstant +handshake-change-cipher-spec+ 255)  ;; Not really a handshake
(defconstant +handshake-finished+           20)

;;; TLS versions
(defconstant +tls-version-1-0+ #x0301)
(defconstant +tls-version-1-1+ #x0302)
(defconstant +tls-version-1-2+ #x0303)
(defconstant +tls-version-1-3+ #x0304)

;;; Cipher suites
(defconstant +tls-rsa-with-aes-128-cbc-sha+          #x002F)
(defconstant +tls-rsa-with-aes-256-cbc-sha+          #x0035)
(defconstant +tls-rsa-with-aes-128-cbc-sha256+       #x003C)
(defconstant +tls-rsa-with-aes-128-gcm-sha256+       #x009C)
(defconstant +tls-rsa-with-aes-256-gcm-sha384+       #x009D)
(defconstant +tls-ecdhe-rsa-with-aes-128-cbc-sha+    #xC013)
(defconstant +tls-ecdhe-rsa-with-aes-256-cbc-sha+    #xC014)
(defconstant +tls-ecdhe-rsa-with-aes-128-cbc-sha256+ #xC027)
(defconstant +tls-ecdhe-rsa-with-aes-256-cbc-sha384+ #xC028)
(defconstant +tls-ecdhe-rsa-with-aes-128-gcm-sha256+ #xC02F)
(defconstant +tls-ecdhe-rsa-with-aes-256-gcm-sha384+ #xC030)
(defconstant +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+ #xC02B)
(defconstant +tls-ecdhe-ecdsa-with-aes-256-gcm-sha384+ #xC02C)
(defconstant +tls-ecdhe-ecdsa-with-aes-128-cbc-sha+  #xC009)
(defconstant +tls-ecdhe-ecdsa-with-aes-256-cbc-sha+  #xC00A)

;;; TLS 1.3 cipher suites (RFC 8446 Section B.4)
(defconstant +tls13-aes-128-gcm-sha256+              #x1301)
(defconstant +tls13-aes-256-gcm-sha384+              #x1302)
(defconstant +tls13-chacha20-poly1305-sha256+         #x1303)
(defconstant +tls13-aes-128-ccm-sha256+               #x1304)
(defconstant +tls13-aes-128-ccm-8-sha256+             #x1305)

;;; Extension types (RFC 8446 Section 4.2)
(defconstant +ext-server-name+              #x0000)
(defconstant +ext-status-request+           #x0005)
(defconstant +ext-supported-groups+         #x000A)
(defconstant +ext-signature-algorithms+     #x000D)
(defconstant +ext-application-layer-protocol-negotiation+ #x0010)
(defconstant +ext-session-ticket+           #x0023)
(defconstant +ext-early-data+               #x002A)
(defconstant +ext-supported-versions+       #x002B)
(defconstant +ext-psk-key-exchange-modes+   #x002D)
(defconstant +ext-pre-shared-key+           #x0029)
(defconstant +ext-key-share+                #x0033)
;; RFC 9849 Encrypted Client Hello.
(defconstant +ext-encrypted-client-hello+   #xfe0d)
(defconstant +ext-ech-outer-extensions+     #xfd00)

;;; Named groups (RFC 8446 Section 4.2.7)
(defconstant +group-secp256r1+ #x0017)
(defconstant +group-secp384r1+ #x0018)
(defconstant +group-secp521r1+ #x0019)
(defconstant +group-x25519+    #x001D)
;; RFC 10024 7.1: X25519MLKEM768. The recommended post-quantum hybrid group.
(defconstant +group-x25519mlkem768+ #x11EC)

;;; Signature algorithms (RFC 8446 Section 4.2.3)
(defconstant +sig-algo-ecdsa-secp256r1-sha256+      #x0403)
(defconstant +sig-algo-ecdsa-secp384r1-sha384+      #x0503)
(defconstant +sig-algo-ecdsa-secp521r1-sha512+      #x0603)
(defconstant +sig-algo-rsa-pss-rsae-sha256+         #x0804)
(defconstant +sig-algo-rsa-pss-rsae-sha384+         #x0805)
(defconstant +sig-algo-rsa-pss-rsae-sha512+         #x0806)

;;; Compression methods
(defconstant +compression-null+ 0)

(defstruct handshake-state
  state                          ; :init, :client-hello-sent, :server-hello-received, etc.
  version                        ; negotiated version
  cipher-suite                   ; negotiated cipher suite
  compression                    ; negotiated compression
  session-id                     ; session ID
  client-random                  ; 32 bytes
  server-random                  ; 32 bytes
  master-secret                  ; 48 bytes (TLS 1.2) or handshake secret (TLS 1.3)
  key-material                   ; derived key material
  server-certificate              ; parsed server certificate
  server-key-pub                 ; server public key (plist for RSA, bytes for ECDHE/ECDSA)
  private-key                    ; client private key or server private key for RSA decrypt
  shared-secret                  ; ECDH shared secret or RSA encrypted PMS
  server-curve                   ; named curve of server ECDHE key (TLS 1.2)
  pending-write-state            ; pending encryption state
  pending-read-state             ; pending decryption state
  write-state                    ; active write state
  read-state                     ; active read state
  handshake-messages            ; concatenation of handshake messages
  handshake-fragment            ; handshake message read so far, across records
  negotiated-alpn               ; negotiated ALPN protocol string
  alpn-offer                    ; client: every ALPN protocol to offer, in order
  hostname                       ; target hostname for SNI extension
  ;; TLS 1.3 fields
  tls13-transcript-hash         ; running transcript hash (octets)
  tls13-early-secret            ; early secret
  tls13-master-secret           ; master secret (post-handshake)
  tls13-c-hs-traffic-secret     ; client handshake traffic secret
  tls13-s-hs-traffic-secret     ; server handshake traffic secret
  tls13-c-ap-traffic-secret     ; client application traffic secret
  tls13-s-ap-traffic-secret     ; server application traffic secret
  tls13-client-handshake-key    ; client handshake traffic key
  tls13-server-handshake-key    ; server handshake traffic key
  tls13-client-handshake-iv     ; client handshake traffic IV
  tls13-server-handshake-iv     ; server handshake traffic IV
  tls13-handshake-write-seq    ; handshake write sequence number
  tls13-handshake-read-seq     ; handshake read sequence number
  tls13-app-write-seq           ; application write sequence number
  tls13-app-read-seq            ; application read sequence number
  tls13-key-update-replied      ; we already answered a peer's update request
  tls13-client-app-key          ; client application traffic key
  tls13-server-app-key          ; server application traffic key
  tls13-client-app-iv           ; client application traffic IV
  tls13-server-app-iv           ; server application traffic IV
  tls13-key-share-private       ; our ECDHE private key for TLS 1.3
  tls13-key-share-public        ; our ECDHE public key bytes for TLS 1.3
  tls13-peer-key-share          ; peer's key share public key bytes
  tls13-selected-group          ; negotiated named group
  tls13-hash-type               ; hash algorithm for TLS 1.3 (:sha256 or :sha384)
  tls13-is-server               ; T if this is the server side
  tls13-th-after-server-fin     ; transcript hash through server Finished
  tls13-th-after-client-fin     ; transcript hash through client Finished (RMS)
  tls13-psk                     ; resumption PSK accepted/offered
  tls13-psk-ticket              ; ticket bytes offered for resumption
  tls13-psk-age-add             ; ticket_age_add from the NST
  tls13-psk-issue-time          ; universal time when ticket was issued
  tls13-psk-offered             ; T if we put a PSK in our ClientHello
  tls13-psk-accepted            ; T if server accepted our PSK offer
  tls13-cert-request-context    ; client-auth CertificateRequest context
  tls13-client-cert-received    ; T when peer's Certificate was processed
  client-key-pub                ; peer client certificate public key
  tls13-pending-message         ; handshake bytes received, not yet taken as messages
  tls13-hrr                     ; T when ServerHello was a HelloRetryRequest
  tls13-client-status-request   ; T when ClientHello carried status_request
  tls13-stapled-ocsp            ; OCSP response we will staple (server) or received (client)
  tls13-finished-received       ; T if Finished from peer received
  tls13-server-finished-verify  ; expected server Finished verify data
  tls13-client-finished-verify ; expected client Finished verify data
  ;; Encrypted Client Hello (RFC 9849), client side.
  ech-config                    ; selected ECHConfig
  ech-cipher-suite              ; selected HPKE cipher suite
  ech-hpke-context              ; HPKE context reused across a retry
  ech-enc                       ; encapsulated key sent in CH1
  ech-inner-message             ; serialized ClientHelloInner as a handshake message
  ech-outer-message             ; serialized ClientHelloOuter as a handshake message
  ech-inner-random              ; inner ClientHello random
  ech-offered-p                 ; T once an outer ECH extension has been sent
  ech-rejected-p                ; T when the server rejected ECH
  ech-retry-configs             ; retry ECHConfigs from EncryptedExtensions
  ech-grease                    ; T to send a GREASE ECH extension
  ech-accepted                  ; T when the server confirmed ECH acceptance
  ech-hrr-confirmation          ; server: 8-byte HRR confirmation to emit
  ech-public-name               ; public_name from the selected config
  ;; TLS 1.3 early data (0-RTT).
  tls13-early-data-offered
  tls13-early-data-accepted
  tls13-early-data-max
  tls13-early-data-cipher-suite
  tls13-early-data-write-key
  tls13-early-data-write-iv
  tls13-early-data-write-seq
  tls13-early-data-read-key
  tls13-early-data-read-iv
  tls13-early-data-read-seq
  tls13-early-data-retransmit ; client data to resend if the server rejects
  tls13-early-data-skip)       ; server: discard rejected 0-RTT records

(defun increment-sequence-number (state)
  "Increment sequence number for cipher state."
  (setf (cipher-state-sequence-number state)
        (mod (1+ (or (cipher-state-sequence-number state) 0))
             (expt 2 64)))
  state)

(defun encode-sequence-number (seq-num)
  "Encode 8-byte sequence number."
  (let ((bytes (make-array 8 :element-type '(unsigned-byte 8))))
    (loop for i from 7 downto 0
          do (setf (aref bytes i) (logand seq-num #xFF))
             (setf seq-num (ash seq-num -8)))
    bytes))

(defun init-handshake-state ()
  "Initialize handshake state."
  (make-handshake-state
   :state :init
   :version +tls-version-1-2+
   :client-random (cl-ssl.crypto:generate-random-bytes 32)
   :handshake-messages (make-array 0 :element-type '(unsigned-byte 8) :adjustable t
                                    :fill-pointer 0)
   :tls13-transcript-hash (make-array 0 :element-type '(unsigned-byte 8))
   :tls13-handshake-write-seq 0
   :tls13-handshake-read-seq 0
   :tls13-app-write-seq 0
   :tls13-app-read-seq 0
   :tls13-key-update-replied nil
   :tls13-hash-type :sha256))

(defun append-handshake-message (state msg-bytes)
  "Append handshake message bytes to the accumulator."
  (let ((current (handshake-state-handshake-messages state))
        (len (length msg-bytes)))
    (when (> len 0)
      (let ((new-len (+ (length current) len)))
        (when (> new-len (array-total-size current))
          ;; CRITICAL: must capture adjust-array's return value — SBCL may
          ;; return a new array (with displaced data) when adjusting a
          ;; fill-pointer array. Without this, the fill-pointer is set on
          ;; the old (now garbage) array and the new data is lost.
          (setf (handshake-state-handshake-messages state)
                (adjust-array current (* new-len 2))))
        (setf (fill-pointer (handshake-state-handshake-messages state)) new-len)
        (replace (handshake-state-handshake-messages state) msg-bytes
                 :start1 (- new-len len))))))

(defun tls13-apply-hrr-transcript (state hrr-payload &optional (hash-type :sha256))
  "Apply the RFC 8446 Section 4.4.1 HelloRetryRequest transcript rewrite.

After a HelloRetryRequest, the ClientHello that preceded it is REPLACED in
the transcript by the synthetic message_hash entry:

  FE 00 00 <Hash.length> || Hash(messages-before-HRR)

followed by the HelloRetryRequest itself. STATE\'s handshake-messages must
already contain CH1 || HRR-PAYLOAD; they are rewritten in place."
  (let* ((digest-name (ecase hash-type (:sha256 :sha256) (:sha384 :sha384)))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (msgs (handshake-state-handshake-messages state))
         (total (fill-pointer msgs))
         (hrr-len (length hrr-payload))
         (ch1-len (- total hrr-len))
         (ch1 (make-array ch1-len :element-type '(unsigned-byte 8))))
    (replace ch1 msgs :end2 ch1-len)
    (let* ((ch1-hash (ironclad-unsafe:digest-sequence digest-name ch1))
           ;; synthetic handshake header: msg_type=message_hash (254),
           ;; 3-byte length = Hash.length, body = H(ClientHello1)
           (header (vector #xFE
                           (ldb (byte 8 16) hash-len)
                           (ldb (byte 8 8) hash-len)
                           (ldb (byte 8 0) hash-len)))
           (new-msgs (concatenate '(vector (unsigned-byte 8))
                                  header ch1-hash hrr-payload)))
      (setf (fill-pointer msgs) 0)
      (loop for b across new-msgs do (vector-push-extend b msgs))
      (values))))

;;; Message encoding

(defun encode-handshake-into (buffer msg-type payload)
  "Write a handshake message (type + length + payload) into BUFFER at 0.
BUFFER must be at least (+ 4 (length payload)) long."
  (let ((len (length payload)))
    (setf (aref buffer 0) msg-type
          (aref buffer 1) (logand (ash len -16) #xFF)
          (aref buffer 2) (logand (ash len -8) #xFF)
          (aref buffer 3) (logand len #xFF))
    (replace buffer payload :start1 4)
    buffer))

(defun encode-handshake (msg-type payload)
  "Encode handshake message."
  (let ((len (length payload)))
    (let ((bytes (make-array (+ 4 len) :element-type '(unsigned-byte 8))))
      ;; Message type
      (setf (aref bytes 0) msg-type)
      ;; Length (24 bits)
      (setf (aref bytes 1) (logand (ash len -16) #xFF))
      (setf (aref bytes 2) (logand (ash len -8) #xFF))
      (setf (aref bytes 3) (logand len #xFF))
      ;; Payload
      (replace bytes payload :start1 4)
      bytes)))

(declaim (inline %be16 %be24 %put-be16 %put-be24))

(defun %put-be16 (vec pos n)
  "Write N as unsigned 16-bit big-endian into VEC at POS. Returns the new POS."
  (declare (type (simple-array (unsigned-byte 8) (*)) vec)
           (type fixnum pos)
           (optimize (speed 3) (safety 0)))
  (setf (aref vec pos) (logand (ash n -8) #xFF)
        (aref vec (1+ pos)) (logand n #xFF))
  (+ pos 2))

(defun %put-be24 (vec pos n)
  "Write N as unsigned 24-bit big-endian into VEC at POS. Returns the new POS."
  (declare (type (simple-array (unsigned-byte 8) (*)) vec)
           (type fixnum pos)
           (optimize (speed 3) (safety 0)))
  (setf (aref vec pos) (logand (ash n -16) #xFF)
        (aref vec (1+ pos)) (logand (ash n -8) #xFF)
        (aref vec (+ pos 2)) (logand n #xFF))
  (+ pos 3))

(declaim (inline %be16 %be24))
(defun %be16 (vec pos)
  "Read unsigned 16-bit big-endian integer from VEC at POS."
  (declare (type (simple-array (unsigned-byte 8) (*)) vec)
           (type fixnum pos)
           (optimize (speed 3) (safety 0)))
  (logior (ash (aref vec pos) 8) (aref vec (1+ pos))))

(defun %be24 (vec pos)
  "Read unsigned 24-bit big-endian integer from VEC at POS."
  (declare (type (simple-array (unsigned-byte 8) (*)) vec)
           (type fixnum pos)
           (optimize (speed 3) (safety 0)))
  (logior (ash (aref vec pos) 16)
          (ash (aref vec (1+ pos)) 8)
          (aref vec (+ pos 2))))

(defun encode-client-hello-payload (state cipher-suites compression extensions ext-len)
  "Build ClientHello payload byte vector."
  (let* ((sid (or (handshake-state-session-id state) #()))
         (payload (make-array (+ 2 32 1 (length sid) 2 (length cipher-suites)
                                    1 (length compression)
                                    (if extensions (+ 2 ext-len) 0))
                              :element-type '(unsigned-byte 8)))
         (pos 0)
         (version (or (handshake-state-version state) #x0303)))
    (let ((sid (or (handshake-state-session-id state) #())))
      (setf (aref payload pos) (logand (ash version -8) #xFF)) (incf pos)
      (setf (aref payload pos) (logand version #xFF)) (incf pos)
      (replace payload (handshake-state-client-random state) :start1 pos) (incf pos 32)
      (setf (aref payload pos) (length sid)) (incf pos)
      (when (> (length sid) 0)
        (replace payload sid :start1 pos) (incf pos (length sid))))
    (setf (aref payload pos) (logand (ash (length cipher-suites) -8) #xFF))
    (setf (aref payload (1+ pos)) (logand (length cipher-suites) #xFF))
    (incf pos 2)
    (replace payload cipher-suites :start1 pos) (incf pos (length cipher-suites))
    (setf (aref payload pos) (length compression)) (incf pos)
    (replace payload compression :start1 pos) (incf pos (length compression))
    (when extensions
      (setf (aref payload pos) (logand (ash ext-len -8) #xFF)) (incf pos)
      (setf (aref payload pos) (logand ext-len #xFF)) (incf pos)
      (dolist (ext extensions)
        (replace payload ext :start1 pos) (incf pos (length ext))))
    payload))

(defun %generate-ch-key-shares (state)
  "Generate key shares for X25519MLKEM768, x25519 and secp256r1.
Skipped during HRR retry (the replacement share is already stored)."
  (unless (handshake-state-tls13-hrr state)
    (let* ((pq-priv nil) (pq-pub nil)
           (x25519-priv nil) (x25519-pub nil)
           (p256-priv nil) (p256-pub nil))
      (multiple-value-bind (priv pub)
          (cl-ssl.crypto:x25519mlkem768-key-pair)
        (setf pq-priv priv pq-pub pub))
      (multiple-value-bind (priv pub)
          (cl-ssl.crypto:ecdh-generate-key :x25519)
        (setf x25519-priv priv x25519-pub pub))
      (multiple-value-bind (priv pub)
          (cl-ssl.crypto:ecdh-generate-key :secp256r1)
        (setf p256-priv priv p256-pub pub))
      (setf (handshake-state-tls13-key-share-private state)
            (list (cons +group-x25519mlkem768+ pq-priv)
                  (cons +group-x25519+ x25519-priv)
                  (cons +group-secp256r1+ p256-priv)))
      (setf (handshake-state-tls13-key-share-public state)
            (list (cons +group-x25519mlkem768+ pq-pub)
                  (cons +group-x25519+ x25519-pub)
                  (cons +group-secp256r1+ p256-pub))))))

(defun client-hello-cipher-suites (state tls13-p legacy-version
                                   &optional ech-p)
  "The cipher suite list to offer, in preference order. A suite the state has
already chosen wins; otherwise the list depends on the version.  ECH-P keeps
the inner ClientHello to TLS 1.3 only, as RFC 9849 Section 6.1 requires."
  (cond ((and ech-p tls13-p)
         #(#x13 #x01 #x13 #x02 #x13 #x03))
        ((handshake-state-cipher-suite state)
         (handshake-state-cipher-suite state))
        (tls13-p
         ;; TLS 1.3 suites plus TLS 1.2 fallbacks
         #(#x13 #x01 #x13 #x02 #x13 #x03
           #xC0 #x2F #xC0 #x30
           #x00 #x9C #x00 #x9D))
        ((>= legacy-version #x0303)
         ;; TLS 1.2+: prefer GCM suites
         #(#x00 #x2F #x00 #x35 #x00 #x3C
           #xC0 #x13 #xC0 #x14
           #xC0 #x27 #xC0 #x2F #xC0 #x30))
        (t
         ;; TLS 1.0/1.1: CBC suites only (no GCM)
         #(#x00 #x2F #x00 #x35
           #xC0 #x13 #xC0 #x14))))

(defun client-hello-legacy-extensions (state tls13-p)
  "The extensions every ClientHello needs, in wire order.

Secure renegotiation is unconditional. For TLS <= 1.2 we must also advertise
supported_groups, ec_point_formats and signature_algorithms ourselves; the
TLS 1.3 path adds its own alongside key_share, and duplicates are illegal."
  (declare (ignore state))
  ;; RFC 5746 3.4: renegotiated_connection<0..255>, empty on a first
  ;; handshake - one zero byte. Two zero bytes were malformed, and strict
  ;; servers (the Kilo gateway) dropped the connection on the ClientHello.
  (let ((exts (list (encode-extension #xff01 (vector 0)))))
    (unless tls13-p
      ;; supported_groups (RFC 8422): x25519, secp256r1, secp384r1
      (setf exts (append exts
                      (list (encode-extension
                             #x000a
                             (vector #x00 #x06   ; list length
                                     #x00 #x1d   ; x25519
                                     #x00 #x17   ; secp256r1
                                     #x00 #x18))  ; secp384r1
                            ;; ec_point_formats: uncompressed only
                            (encode-extension #x000b (vector #x01 #x00))
                            ;; RFC 5246: advertise RSA & ECDSA over
                            ;; sha256/sha384/sha1 so servers can pick
                            ;; CBC/SHA1 suites too
                            (encode-extension
                             #x000d
                             (vector #x00 #x06   ; list length
                                     #x04 #x01   ; sha256+rsa
                                     #x05 #x01   ; sha384+rsa
                                     #x02 #x01)))))) ; sha1+rsa
    exts))

(defun client-hello-tls13-extensions (state tls13-p &key ech-p)
  "The TLS 1.3-only ClientHello extensions, in wire order. NIL before TLS 1.3.

pre_shared_key is deliberately absent: it has to come last, after the
payload is built, because the binders hash the message that precedes them.
ECH-P narrows supported_versions to TLS 1.3 and omits PSK modes, because an
ECH ClientHelloInner must not offer TLS 1.2 or a resumption from it."
  (when tls13-p
    (let ((exts (list (encode-supported-versions-extension
                       (if ech-p
                           (list +tls-version-1-3+)
                           (list +tls-version-1-3+ +tls-version-1-2+))))))
      ;; key_share: offer X25519MLKEM768, x25519 and secp256r1. Post-HRR the
      ;; public alist holds just the share for the group the server asked for.
      (%generate-ch-key-shares state)
      (setf exts
            (append exts
                    (list (encode-key-share-extension
                           (handshake-state-tls13-key-share-public state))
                          ;; supported_groups is required alongside key_share.
                          ;; Shares go out for the first three only, so a server
                          ;; picking secp384r1 triggers HelloRetryRequest.
                          (encode-supported-groups-extension
                           (list +group-x25519mlkem768+ +group-x25519+
                                 +group-secp256r1+ +group-secp384r1+))
                          (encode-signature-algorithms-extension
                           (list +sig-algo-ecdsa-secp256r1-sha256+
                                 +sig-algo-ecdsa-secp384r1-sha384+
                                 +sig-algo-ecdsa-secp521r1-sha512+
                                 +sig-algo-rsa-pss-rsae-sha256+
                                 +sig-algo-rsa-pss-rsae-sha384+
                                 +sig-algo-rsa-pss-rsae-sha512+
                                 cl-ssl.crypto:+tls13-sig-algo-ml-dsa-44+
                                 cl-ssl.crypto:+tls13-sig-algo-ml-dsa-65+
                                 cl-ssl.crypto:+tls13-sig-algo-ml-dsa-87+
                                 #x0401            ; rsa_pkcs1_sha256
                                 #x0501            ; rsa_pkcs1_sha384
                                 #x0601))          ; rsa_pkcs1_sha512
                          ;; RFC 6066 8: CertificateStatusRequest is a
                          ;; status_type (1, ocsp) and an OCSPStatusRequest
                          ;; of two empty lists. Two zero bytes (status_type
                          ;; 0, cut short) were malformed: strict servers
                          ;; dropped the connection on the ClientHello.
                          (encode-extension +ext-status-request+
                                             (vector #x01 #x00 #x00 #x00 #x00)))))
      (when (and (handshake-state-tls13-psk state) (not ech-p))
        (setf exts (append exts
                        (list (encode-psk-key-exchange-modes-extension
                               '(#x01))))))
      (when (and (handshake-state-tls13-early-data-offered state)
                 (not ech-p))
        (setf exts (append exts
                        (list (encode-extension +ext-early-data+ #())))))
      exts)))

(defun %octets->uint32 (x)
  "X as a 32-bit unsigned integer, or NIL when it is not one.

X is either an integer - the form the PSK extension decoder produces for
obfuscated_ticket_age - or four octets, the form the session cache stores for
age_add. Both spellings turn up on the same check, so both are read here
rather than each caller guessing."
  (cond ((and (integerp x) (<= 0 x #xFFFFFFFF)) x)
        ((and (or (vectorp x) (listp x)) (eql 4 (length x))
              (every (lambda (o) (and (integerp o) (<= 0 o 255))) x))
         (logior (ash (elt x 0) 24) (ash (elt x 1) 16)
                 (ash (elt x 2) 8) (elt x 3)))
        (t nil)))

(defun psk-obfuscated-ticket-age (state)
  "RFC 8446 4.2.11: ticket_age plus the per-ticket age_add, in milliseconds."
  (let* ((age-add-int (or (%octets->uint32
                           (handshake-state-tls13-psk-age-add state))
                          0)))
    (ldb (byte 32 0)
         (+ (* (- (get-universal-time)
                  (or (handshake-state-tls13-psk-issue-time state)
                      (get-universal-time)))
                1000)
            age-add-int))))

(defun encode-client-hello-psk (state cipher-suites compression
                                   extensions ext-len)
  "Encode a ClientHello carrying a PSK offer, in the two stages RFC 8446 needs.

The pre_shared_key extension must be the last extension and its binders are
computed over the partial message up to the binder values, so we encode once
with placeholder binders to fix every length field, then patch the binders in."
  (let* ((psk (handshake-state-tls13-psk state))
         (hash-type (handshake-state-tls13-hash-type state))
         (hash-len (ecase hash-type (:sha256 32) (:sha384 48)))
         (psk-ext-placeholder
          (encode-pre-shared-key-extension-client
           (list (list (handshake-state-tls13-psk-ticket state)
                       (psk-obfuscated-ticket-age state)))
           (list (make-array hash-len :element-type '(unsigned-byte 8)
                             :initial-element 0))))
         (total-ext-len (+ ext-len (length psk-ext-placeholder)))
         (payload (encode-client-hello-payload
                   state cipher-suites compression
                   (append (nreverse extensions) (list psk-ext-placeholder))
                   total-ext-len))
         (full-msg-len (+ 4 (length payload)))
         ;; The transcript covers the message up to and including the
         ;; identities, excluding the binders length (2), the binder length
         ;; prefix (1) and the binder itself.
         (prefix-len (- full-msg-len hash-len 3)))
    (let ((full-msg (encode-handshake +handshake-client-hello+ payload)))
      ;; TLS 1.3 ClientHello must carry legacy_version 0x0303
      (setf (aref full-msg 4) #x03 (aref full-msg 5) #x03)
      (replace full-msg (psk-binder psk (subseq full-msg 0 prefix-len)
                                    hash-type hash-len)
               :start1 (- full-msg-len hash-len))
      full-msg)))

(defun psk-binder (psk prefix hash-type hash-len)
  "The PSK binder over PREFIX, the partial ClientHello (RFC 8446 4.2.11.2).
The PSK is the only secret available before the handshake keys exist, so the
binder comes from the early secret and the resumption binder key."
  (let* ((zeros (make-array hash-len :element-type '(unsigned-byte 8)
                            :initial-element 0))
         (early-secret (cl-ssl.crypto:tls13-extract-secret
                        zeros psk hash-type)))
    (cl-ssl.crypto:tls13-compute-binder early-secret prefix hash-type)))

(defun client-hello-sni-alpn-extensions (state &optional server-name)
  "SNI and ALPN, in wire order, each present only when it applies.
SERVER-NAME overrides the state's hostname, which ECH uses to put the
public name in ClientHelloOuter."
  (let ((exts nil))
    (when (or server-name (handshake-state-hostname state))
      (push (encode-sni (or server-name (handshake-state-hostname state)))
            exts))
    ;; the client offers its whole list: a server that does not speak the
    ;; first protocol picks a later one (api.telegram.org refuses h2 and
    ;; answers no_application_protocol to an offer of h2 alone)
    (cond ((handshake-state-alpn-offer state)
           (push (encode-alpn (handshake-state-alpn-offer state)) exts))
          ((handshake-state-negotiated-alpn state)
           (push (encode-alpn (list (handshake-state-negotiated-alpn state))) exts)))
    (nreverse exts)))

(defun encode-client-hello-simple (state tls13-p cipher-suites compression
                                  extensions ext-len)
  "Encode a ClientHello with no PSK offer, from the finished extension list."
  (let ((payload (encode-client-hello-payload
                  state cipher-suites compression
                  (nreverse extensions) ext-len)))
    (when tls13-p
      ;; A TLS 1.3 ClientHello carries legacy_version 0x0303; the real
      ;; versions live in supported_versions.
      (setf (aref payload 0) #x03 (aref payload 1) #x03))
    (encode-handshake +handshake-client-hello+ payload)))

(defun encode-client-hello-message (state tls13-p cipher-suites compression
                                   extensions)
  "Encode a ClientHello from EXTENSIONS in wire order."
  (let ((ext-len (reduce #'+ extensions :key #'length :initial-value 0)))
    (let ((payload (encode-client-hello-payload
                    state cipher-suites compression extensions ext-len)))
      (when tls13-p
        ;; A TLS 1.3 ClientHello carries legacy_version 0x0303; the real
        ;; versions live in supported_versions.
        (setf (aref payload 0) #x03 (aref payload 1) #x03))
      (encode-handshake +handshake-client-hello+ payload))))

(defun encode-ech-client-hello (state tls13-p cipher-suites compression
                                legacy-extensions tls13-extensions)
  "Build the ClientHelloOuter and ClientHelloInner for ECH.
Returns (VALUES OUTER-MESSAGE INNER-MESSAGE T)."
  (let* ((config (handshake-state-ech-config state))
         (suite (handshake-state-ech-cipher-suite state))
         (contents (cl-ssl.ech:ech-config-contents config))
         (key-config (cl-ssl.ech:ech-config-contents-key-config contents))
         (public-name (cl-ssl.ech:ech-config-contents-public-name contents))
         (hostname (handshake-state-hostname state))
         (sni-length (if hostname
                         (length (flexi-streams:string-to-octets
                                  hostname :external-format :utf-8))
                         0))
         (inner-extensions
           (append legacy-extensions
                   (client-hello-sni-alpn-extensions state)
                   tls13-extensions
                   (list (encode-extension
                          +ext-encrypted-client-hello+
                          (cl-ssl.ech:encode-ech-inner-extension-data)))))
         (inner-message (encode-client-hello-message
                         state tls13-p cipher-suites compression
                         inner-extensions))
         (saved-session-id (handshake-state-session-id state))
         (encoded-body nil))
    ;; EncodedClientHelloInner has an empty legacy_session_id.  Build the
    ;; same message once more with that one field cleared rather than splicing
    ;; bytes, so every length stays consistent.
    (unwind-protect
         (progn
           (setf (handshake-state-session-id state) #())
           (setf encoded-body
                 (subseq (encode-client-hello-message
                          state tls13-p cipher-suites compression
                          inner-extensions)
                         4)))
      (setf (handshake-state-session-id state) saved-session-id))
    (let* ((padding (cl-ssl.ech:ech-padding-length
                     (length encoded-body)
                     (cl-ssl.ech:ech-config-contents-maximum-name-length contents)
                     sni-length))
           (padded-inner (concatenate
                          '(vector (unsigned-byte 8))
                          encoded-body
                          (make-array padding :element-type '(unsigned-byte 8)
                                      :initial-element 0)))
           (existing-context (handshake-state-ech-hpke-context state))
           (context nil)
           (enc nil))
      (if existing-context
          ;; A second ClientHello after HRR reuses the HPKE context and sends
          ;; an empty enc (RFC 9849 Section 6.1.5).
          (setf context existing-context
                enc (make-array 0 :element-type '(unsigned-byte 8)))
          (multiple-value-setq (context enc)
            (cl-ssl.ech:hpke-setup-base-s
             (cl-ssl.ech:ech-hpke-key-config-public-key key-config)
             (cl-ssl.ech:ech-config-info config)
             :kdf-id (cl-ssl.ech:ech-hpke-cipher-suite-kdf-id suite)
             :aead-id (cl-ssl.ech:ech-hpke-cipher-suite-aead-id suite))))
      (let* ((tag-length 16)
             (payload-length (+ (length padded-inner) tag-length))
             (placeholder (make-array payload-length
                                      :element-type '(unsigned-byte 8)
                                      :initial-element 0))
             (outer-extensions
               (append legacy-extensions
                       (client-hello-sni-alpn-extensions state public-name)
                       tls13-extensions
                       (list (encode-extension
                              +ext-encrypted-client-hello+
                              (cl-ssl.ech:encode-ech-outer-extension-data
                               suite
                               (cl-ssl.ech:ech-hpke-key-config-config-id
                                key-config)
                               enc placeholder)))))
             (saved-random (handshake-state-client-random state))
             (outer-body nil))
        ;; RFC 9849 Section 6.1 rule 4: ClientHelloOuter.random MUST be fresh,
        ;; not the inner random.  The inner hello is already serialized above.
        (unwind-protect
             (progn
               (setf (handshake-state-client-random state)
                     (cl-ssl.crypto:generate-random-bytes 32))
               (setf outer-body
                     (subseq (encode-client-hello-message
                              state tls13-p cipher-suites compression
                              outer-extensions)
                             4)))
          (setf (handshake-state-client-random state) saved-random))
        ;; The ECH extension is last and its payload is the final field, so
        ;; the payload occupies the last PAYLOAD-LENGTH bytes.
        (let* ((aad (copy-seq outer-body))
               (payload-start (- (length outer-body) payload-length))
               (ciphertext (cl-ssl.ech:hpke-seal context aad padded-inner)))
          (unless (= (length ciphertext) payload-length)
            (error "ECH: HPKE produced ~D bytes, expected ~D"
                   (length ciphertext) payload-length))
          (replace outer-body ciphertext :start1 payload-start)
          (let ((outer-message
                  (encode-handshake +handshake-client-hello+ outer-body)))
            ;; State the confirmation step and a retry need.
            (setf (handshake-state-ech-hpke-context state) context
                  (handshake-state-ech-enc state) enc
                  (handshake-state-ech-inner-message state) inner-message
                  (handshake-state-ech-outer-message state) outer-message
                  (handshake-state-ech-inner-random state)
                  (subseq inner-message 6 38)
                  (handshake-state-ech-public-name state) public-name
                  (handshake-state-ech-offered-p state) t)
            (values outer-message inner-message t)))))))

(defun encode-grease-ech-extension ()
  "A GREASE encrypted_client_hello extension (RFC 9849 Section 6.2.1).
The fields are random, but the shape and enc are plausible so that a client
without a configuration does not stand out from one that has ECH."
  (let* ((suite (cl-ssl.ech:make-ech-hpke-cipher-suite
                 :kdf-id cl-ssl.ech:+hpke-kdf-hkdf-sha256+
                 :aead-id cl-ssl.ech:+hpke-aead-aes-128-gcm+))
         (config-id (aref (cl-ssl.crypto:generate-random-bytes 1) 0))
         (enc (nth-value 1 (cl-ssl.crypto:ecdh-generate-key :x25519)))
         (payload (cl-ssl.crypto:generate-random-bytes
                   (+ 128 (mod (aref (cl-ssl.crypto:generate-random-bytes 1) 0)
                               128)))))
    (encode-extension
     +ext-encrypted-client-hello+
     (cl-ssl.ech:encode-ech-outer-extension-data
      suite config-id enc payload))))

(defun encode-client-hello (state)
  "Encode ClientHello message. Includes SNI if hostname is set.
For TLS 1.3 offers, legacy_version is always #x0303 and the real versions
are carried in the supported_versions extension along with key_share.
When an ECH config is selected, returns (VALUES OUTER INNER T); the caller
sends OUTER but puts INNER in the transcript."
  (let* ((version (or (handshake-state-version state) #x0303))
         (tls13-p (>= version +tls-version-1-3+))
         (ech-p (and tls13-p (handshake-state-ech-config state)))
         ;; TLS 1.3 ClientHello must use legacy_version 0x0303
         (legacy-version (if tls13-p +tls-version-1-2+ version))
         (cipher-suites (client-hello-cipher-suites state tls13-p
                                                   legacy-version ech-p))
         (compression #(#x00))
         ;; TLS 1.3 compatibility mode requires a non-empty legacy_session_id
         (session-id (or (handshake-state-session-id state)
                         (if tls13-p
                             (cl-ssl.crypto:generate-random-bytes 32)
                             #())))
         (extensions nil)
         (ext-len 0))
    (setf (handshake-state-session-id state) session-id)
    (if ech-p
        (encode-ech-client-hello
         state tls13-p cipher-suites compression
         (client-hello-legacy-extensions state tls13-p)
         (client-hello-tls13-extensions state tls13-p :ech-p t))
        (progn
          ;; Extensions in wire order. pre_shared_key is missing on purpose:
          ;; it has to be appended after the payload is built, so its binders
          ;; can hash the message that precedes them.
          (dolist (ext (append (client-hello-legacy-extensions state tls13-p)
                               (client-hello-sni-alpn-extensions state)
                               (client-hello-tls13-extensions state tls13-p)))
            (push ext extensions)
            (incf ext-len (length ext)))
          (when (handshake-state-ech-grease state)
            (let ((ext (encode-grease-ech-extension)))
              (push ext extensions)
              (incf ext-len (length ext))))
          (if (and tls13-p (handshake-state-tls13-psk state))
              (encode-client-hello-psk state cipher-suites compression
                                       extensions ext-len)
              (encode-client-hello-simple state tls13-p cipher-suites
                                          compression extensions ext-len))))))

(defun server-hello-extension-bytes (state tls13-p)
  "The extension block for this ServerHello, or NIL when it has none."
  (let ((exts
          (encode-server-hello-extensions
           (handshake-state-negotiated-alpn state)
           (when tls13-p
             ;; selected group plus our public share for it
             (cons (or (handshake-state-tls13-selected-group state)
                       +group-secp256r1+)
                   (handshake-state-tls13-key-share-public state)))
           (and tls13-p
                (handshake-state-tls13-psk state)
                (handshake-state-tls13-psk-accepted state)))))
    (if (handshake-state-ech-hrr-confirmation state)
        (concatenate '(vector (unsigned-byte 8))
                     (or exts #())
                     (encode-extension
                      +ext-encrypted-client-hello+
                      (handshake-state-ech-hrr-confirmation state)))
        exts)))

(defun encode-server-hello (state)
  "Encode ServerHello message. Uses negotiated-alpn from state if set.
For TLS 1.3, legacy_version is #x0303 and supported_versions + key_share
extensions carry the negotiated version and server key exchange."
  (let* ((tls13-p (= (handshake-state-version state) +tls-version-1-3+))
         (session-id (or (handshake-state-session-id state)
                         (cl-ssl.crypto:generate-random-bytes 32)))
         (version (if tls13-p +tls-version-1-2+
                      (or (handshake-state-version state) #x0303)))
         (extensions-bytes (server-hello-extension-bytes state tls13-p))
         (ext-field-len (if extensions-bytes
                            (+ 2 (length extensions-bytes))
                            0))
         (payload (make-array (+ 2 32 1 (length session-id) 2 1 ext-field-len)
                              :element-type '(unsigned-byte 8)))
         (pos (%put-be16 payload 0 version)))
    (replace payload (handshake-state-server-random state) :start1 pos)
    (incf pos 32)
    (setf (aref payload pos) (length session-id))
    (replace payload session-id :start1 (1+ pos))
    (incf pos (+ 1 (length session-id)))
    (replace payload (encode-cipher-suite (handshake-state-cipher-suite state))
             :start1 pos)
    (setf (aref payload (+ pos 2)) #x00)   ; compression method: null
    (incf pos 3)
    (when extensions-bytes
      (setf pos (%put-be16 payload pos (length extensions-bytes)))
      (replace payload extensions-bytes :start1 pos))
    (encode-handshake +handshake-server-hello+ payload)))

(defun encode-cipher-suite (suite)
  "Encode cipher suite to 2 bytes."
  (vector (logand (ash suite -8) #xFF)
          (logand suite #xFF)))

(defun encode-certificate (cert-list)
  "Encode Certificate message (RFC 5246 Section 7.4.2) for CERT-LIST:
certificate_list_length(3) || (certificate_length(3) || certificate_der)*.
CERT-LIST is DER bytes, leaf first, then every intermediate.  Sending only
the leaf makes a client fail with \"unable to get local issuer certificate\"
even though the intermediate is present in the PEM file."
  (let* ((entries
           (mapcar (lambda (cert)
                     (let ((entry (make-array (+ 3 (length cert))
                                              :element-type '(unsigned-byte 8))))
                       (%put-be24 entry 0 (length cert))
                       (replace entry cert :start1 3)
                       entry))
                   cert-list))
         (list-len (reduce #'+ entries :key #'length :initial-value 0))
         (payload (make-array (+ 3 list-len) :element-type '(unsigned-byte 8)))
         (position 3))
    (%put-be24 payload 0 list-len)
    (dolist (entry entries)
      (replace payload entry :start1 position)
      (incf position (length entry)))
    (encode-handshake +handshake-certificate+ payload)))

(defun encode-server-key-exchange (params)
  "Encode ServerKeyExchange message."
  (encode-handshake +handshake-server-key-exchange+ params))

(defun encode-server-hello-done ()
  "Encode ServerHelloDone message."
  (encode-handshake +handshake-server-hello-done+ #()))

;;; TLS 1.3 extension encoding

(defun encode-extension (ext-type ext-data)
  "Encode a TLS extension: type(2) + length(2) + data."
  (let* ((data-len (length ext-data))
         (result (make-array (+ 4 data-len) :element-type '(unsigned-byte 8))))
    (setf (aref result 0) (logand (ash ext-type -8) #xFF))
    (setf (aref result 1) (logand ext-type #xFF))
    (setf (aref result 2) (logand (ash data-len -8) #xFF))
    (setf (aref result 3) (logand data-len #xFF))
    (when (> data-len 0)
      (replace result ext-data :start1 4))
    result))

(defun encode-supported-versions-extension (versions)
  "Encode supported_versions extension. VERSIONS is a list of version integers."
  (let* ((data-len (+ 1 (* 2 (length versions))))
         (data (make-array data-len :element-type '(unsigned-byte 8)))
         (pos 0))
    ;; Version list length (1 byte)
    (setf (aref data pos) (* 2 (length versions))) (incf pos)
    ;; Versions (2 bytes each, big-endian, most recent first)
    (dolist (v (sort versions #'>))
      (setf (aref data pos) (logand (ash v -8) #xFF)) (incf pos)
      (setf (aref data pos) (logand v #xFF)) (incf pos))
    (encode-extension +ext-supported-versions+ data)))

(defun encode-key-share-entry (group key-exchange)
  "Encode a single key_share entry: group(2) + length(2) + key_exchange."
  (let* ((ke-len (length key-exchange))
         (entry (make-array (+ 4 ke-len) :element-type '(unsigned-byte 8))))
    (setf (aref entry 0) (logand (ash group -8) #xFF))
    (setf (aref entry 1) (logand group #xFF))
    (setf (aref entry 2) (logand (ash ke-len -8) #xFF))
    (setf (aref entry 3) (logand ke-len #xFF))
    (when (> ke-len 0)
      (replace entry key-exchange :start1 4))
    entry))

(defun encode-key-share-extension (entries &optional server-hello-p)
  "Encode key_share extension.
ClientHello form (default): client_shares vector = u16 length + entries.
ServerHello form (SERVER-HELLO-P): single KeyShareEntry without outer length."
  (let ((all-entries (apply #'concatenate '(vector (unsigned-byte 8))
                            (mapcar (lambda (e)
                                      (encode-key-share-entry (car e) (cdr e)))
                                    entries))))
    (if server-hello-p
        (encode-extension +ext-key-share+ all-entries)
        (let ((data (concatenate '(vector (unsigned-byte 8))
                                 (vector (logand (ash (length all-entries) -8) #xFF)
                                         (logand (length all-entries) #xFF))
                                 all-entries)))
          (encode-extension +ext-key-share+ data)))))

(defun encode-supported-groups-extension (groups)
  "Encode supported_groups extension (RFC 8446 Section 4.2.7).
GROUPS is a list of 2-byte named group IDs."
  (let ((data (make-array (+ 2 (* 2 (length groups)))
                          :element-type '(unsigned-byte 8))))
    ;; list length
    (setf (aref data 0) (ldb (byte 8 8) (* 2 (length groups))))
    (setf (aref data 1) (ldb (byte 8 0) (* 2 (length groups))))
    ;; group IDs
    (loop for g in groups
          for i from 2 by 2
          do (setf (aref data i) (ldb (byte 8 8) g)
                   (aref data (+ i 1)) (ldb (byte 8 0) g)))
    (encode-extension +ext-supported-groups+ data)))

(defun encode-signature-algorithms-extension (algos)
  "Encode signature_algorithms extension. ALGOS is a list of 2-byte algorithm IDs."
  (let ((data (make-array (+ 2 (* 2 (length algos))) :element-type '(unsigned-byte 8)))
        (pos 0))
    ;; Algorithm list length
    (setf (aref data pos) (logand (ash (* 2 (length algos)) -8) #xFF)) (incf pos)
    (setf (aref data pos) (logand (* 2 (length algos)) #xFF)) (incf pos)
    ;; Algorithms
    (dolist (algo algos)
      (setf (aref data pos) (logand (ash algo -8) #xFF)) (incf pos)
      (setf (aref data pos) (logand algo #xFF)) (incf pos))
    (encode-extension +ext-signature-algorithms+ data)))

(defun encode-session-ticket-extension ()
  "Encode session_ticket extension (RFC 5077). Empty data in ClientHello
means we are requesting a ticket; non-empty data contains a ticket to resume."
  (encode-extension +ext-session-ticket+ #()))

(defun encode-session-ticket-extension-with-ticket (ticket)
  "Encode session_ticket extension containing TICKET bytes for resumption."
  (encode-extension +ext-session-ticket+ ticket))

(defun decode-session-ticket-extension (payload pos ext-len)
  "Decode session_ticket ext data. Returns ticket bytes or NIL if empty."
  (when (> ext-len 0)
    (subseq payload pos (+ pos ext-len))))

;;; TLS 1.3 message encoding

(defun encode-encrypted-extensions (ext-data)
  "Encode EncryptedExtensions message (TLS 1.3)."
  (let ((payload (make-array (+ 2 (length ext-data)) :element-type '(unsigned-byte 8))))
    ;; Extensions length (2 bytes)
    (setf (aref payload 0) (logand (ash (length ext-data) -8) #xFF))
    (setf (aref payload 1) (logand (length ext-data) #xFF))
    (when (> (length ext-data) 0)
      (replace payload ext-data :start1 2))
    (encode-handshake +handshake-encrypted-extensions+ payload)))

(defun %ub8-vector (values)
  "VECTORS concatenated into one (unsigned-byte 8) vector, in order.
The running offset has to be a plain binding: a LOOP `for` variable is
reassigned by the loop on every iteration, so incrementing one there silently
overwrites each chunk at position 0, 1, 2, ... instead of after the last one."
  (let ((out (make-array (reduce #'+ values :key #'length :initial-value 0)
                         :element-type '(unsigned-byte 8)))
        (pos 0))
    (dolist (value values out)
      (replace out value :start1 pos)
      (incf pos (length value)))))

(defun tls13-cert-entry-extensions (ocsp)
  "The per-certificate extension block, optionally stapling an OCSP response.
An entry with no OCSP is the two zero bytes of an empty extension list."
  (if ocsp
      ;; RFC 8446 4.4.2.1: the extension carries CertificateStatus directly,
      ;; so the response sits in an OCSPResponse vector of its own.
      (let ((ext (encode-extension +ext-status-request+
                                   (%ub8-vector (list (vector 1) ocsp)))))
        (%put-be16-prefix ext))
      (make-array 2 :element-type '(unsigned-byte 8))))

(defun %put-be16-prefix (bytes)
  "BYTES preceded by their length as an unsigned 16-bit vector."
  (%ub8-vector (list (vector (ldb (byte 8 8) (length bytes))
                            (ldb (byte 8 0) (length bytes)))
                     bytes)))

(defun tls13-cert-entry (cert)
  "One CertificateEntry: the DER, then the per-certificate extensions.
CERT is a bare DER vector or a plist (:der bytes :ocsp response)."
  (let* ((der (if (consp cert) (getf cert :der) cert))
         (ocsp (when (consp cert) (getf cert :ocsp)))
         (exts (tls13-cert-entry-extensions ocsp))
         (entry-len (+ 3 (length der) (length exts)))
         (entry (make-array entry-len :element-type '(unsigned-byte 8)))
         (pos (%put-be24 entry 0 (length der))))
    (replace entry der :start1 pos)
    (replace entry exts :start1 (+ pos (length der)))
    entry))

(defun encode-tls13-certificate (cert-list &optional (context #()))
  "Encode TLS 1.3 Certificate message.
CERT-LIST is a list of DER-encoded certificates, or plists
(:der bytes :ocsp response) to staple a per-certificate status.
CONTEXT is the request_context (empty for now)."
  (let* ((entries (mapcar #'tls13-cert-entry cert-list))
         (total-len (reduce #'+ entries :key #'length :initial-value 0))
         (payload (make-array (+ 1 (length context) 3 total-len)
                              :element-type '(unsigned-byte 8)))
         (pos (if (zerop (length context))
                  (progn (setf (aref payload 0) 0) 1)
                  (progn (setf (aref payload 0) (length context))
                         (replace payload context :start1 1)
                         (+ 1 (length context))))))
    (setf pos (%put-be24 payload pos total-len))
    (dolist (entry entries entry)
      (replace payload entry :start1 pos)
      (incf pos (length entry)))
    (encode-handshake +handshake-certificate+ payload)))

(defun encode-psk-key-exchange-modes-extension (modes)
  "Encode psk_key_exchange_modes extension. MODES is a list of 1-byte IDs
(0x01 = psk_dhe_ke)."
  (let ((data (make-array (+ 1 (length modes)) :element-type '(unsigned-byte 8))))
    (setf (aref data 0) (length modes))
    (loop for m in modes
          for i from 1
          do (setf (aref data i) m))
    (encode-extension +ext-psk-key-exchange-modes+ data)))

(defun encode-pre-shared-key-extension-client (identities binders)
  "Encode pre_shared_key extension for ClientHello.
IDENTITIES is a list of (ticket-bytes obfuscated-age-uint32).
BINDERS is a list of binder byte vectors (same length as IDENTITIES)."
  (let* ((ids-data (apply #'concatenate '(vector (unsigned-byte 8))
                          (loop for (ticket age) in identities
                                collect (concatenate
                                         '(vector (unsigned-byte 8))
                                         (vector (ldb (byte 8 8) (length ticket))
                                                 (ldb (byte 8 0) (length ticket)))
                                         ticket
                                         (vector (ldb (byte 8 24) age)
                                                 (ldb (byte 8 16) age)
                                                 (ldb (byte 8 8) age)
                                                 (ldb (byte 8 0) age))))))
         (binders-data (apply #'concatenate '(vector (unsigned-byte 8))
                              (loop for b in binders
                                    collect (concatenate
                                             '(vector (unsigned-byte 8))
                                             (vector (length b)) b))))
         (data (concatenate '(vector (unsigned-byte 8))
                            (vector (ldb (byte 8 8) (length ids-data))
                                    (ldb (byte 8 0) (length ids-data)))
                            ids-data
                            (vector (ldb (byte 8 8) (length binders-data))
                                    (ldb (byte 8 0) (length binders-data)))
                            binders-data)))
    (encode-extension +ext-pre-shared-key+ data)))

(defun encode-pre-shared-key-extension-server (selected-index)
  "Encode pre_shared_key extension for ServerHello: selected_identity."
  (encode-extension +ext-pre-shared-key+
                    (vector (ldb (byte 8 8) selected-index)
                            (ldb (byte 8 0) selected-index))))

(defun parse-pre-shared-key-client (payload pos ext-len)
  "Parse pre_shared_key extension data in a ClientHello.
Returns plist (:identities ((ticket . obfuscated-age)) :binders (bytes))."
  (let ((end (+ pos ext-len)))
    (let ((ids-len (%be16 payload pos)))
      (incf pos 2)
      (let ((ids-end (+ pos ids-len))
            (identities nil))
        (loop while (< pos ids-end)
              do (let ((tick-len (logior (ash (aref payload pos) 8)
                                         (aref payload (1+ pos)))))
                   (incf pos 2)
                   (let ((ticket (subseq payload pos (+ pos tick-len))))
                     (incf pos tick-len)
                     (let ((age (logior (ash (aref payload pos) 24)
                                        (ash (aref payload (+ pos 1)) 16)
                                        (ash (aref payload (+ pos 2)) 8)
                                        (aref payload (+ pos 3)))))
                       (incf pos 4)
                       (push (cons ticket age) identities)))))
        (setf identities (nreverse identities))
        ;; binders
        (let* ((binders-len (logior (ash (aref payload pos) 8)
                                    (aref payload (1+ pos))))
               (binders-start (+ pos 2))
               ;; The length field says exactly how many bytes the binders
               ;; occupy; never read past either it or the extension.
               (binders-end (+ binders-start binders-len)))
          (setf pos binders-start)
          (let ((binders nil))
            (loop while (< pos (min end binders-end))
                  do (let ((b-len (aref payload pos)))
                       (incf pos)
                       (push (subseq payload pos (+ pos b-len)) binders)
                       (incf pos b-len)))
            (list :identities identities
                  :binders (nreverse binders))))))))

(defun encode-certificate-request (&optional (context #()))
  "Encode a minimal TLS 1.3 CertificateRequest (RFC 8446 Section 4.3.1):
certificate_request_context<0..255> + empty extensions<2..2^16-1>."
  (let ((payload (make-array (+ 1 (length context) 2)
                             :element-type '(unsigned-byte 8))))
    (setf (aref payload 0) (length context))
    (replace payload context :start1 1)
    ;; extensions length = 0
    (setf (aref payload (+ 1 (length context))) #x00)
    (setf (aref payload (+ 2 (length context))) #x00)
    (encode-handshake +handshake-certificate-request+ payload)))

(defun decode-certificate-request (payload)
  "Decode CertificateRequest body. Returns the request_context bytes."
  (let ((ctx-len (aref payload 0)))
    (subseq payload 1 (+ 1 ctx-len))))

(defconstant +key-update-not-sent+   0)
(defconstant +key-update-requested+  1)

(defun encode-key-update (request-update)
  "Encode KeyUpdate message (RFC 8446 Section 4.6.3).
REQUEST-UPDATE is +key-update-not-sent+ (0) or +key-update-requested+ (1)."
  (encode-handshake +handshake-key-update+
                    (vector (if (= request-update 1) 1 0))))

(defun decode-key-update (payload)
  "Decode KeyUpdate payload. Returns :not-sent or :requested."
  (if (= (aref payload 0) 1) :requested :not-sent))

(defun encode-new-session-ticket (ticket lifetime age-add nonce &optional extensions)
  "Encode NewSessionTicket message (RFC 8446 Section 4.6.1).
TICKET is the opaque identity bytes, LIFETIME in seconds,
AGE-ADD is a 4-byte obfuscation value, NONCE is ticket_nonce bytes.
EXTENSIONS (default none) are appended as the extensions block."
  (let* ((nonce-len (length nonce))
         (ticket-len (length ticket))
         (ext-len (length (or extensions #())))
         (payload (make-array (+ 4 4 1 nonce-len 2 ticket-len 2 ext-len)
                              :element-type '(unsigned-byte 8)))
         (pos 0))
    ;; ticket_lifetime (uint32)
    (setf (aref payload pos) (ldb (byte 8 24) lifetime)) (incf pos)
    (setf (aref payload pos) (ldb (byte 8 16) lifetime)) (incf pos)
    (setf (aref payload pos) (ldb (byte 8 8) lifetime)) (incf pos)
    (setf (aref payload pos) (ldb (byte 8 0) lifetime)) (incf pos)
    ;; ticket_age_add (uint32)
    (dotimes (i 4)
      (setf (aref payload pos) (aref age-add i)) (incf pos))
    ;; ticket_nonce <0..255>
    (setf (aref payload pos) nonce-len) (incf pos)
    (replace payload nonce :start1 pos) (incf pos nonce-len)
    ;; ticket <1..2^16-1>
    (setf (aref payload pos) (ldb (byte 8 8) ticket-len)) (incf pos)
    (setf (aref payload pos) (ldb (byte 8 0) ticket-len)) (incf pos)
    (replace payload ticket :start1 pos) (incf pos ticket-len)
    ;; extensions <0..2^16-1>
    (let ((exts (or extensions #())))
      (setf (aref payload pos) (ldb (byte 8 8) (length exts))) (incf pos)
      (setf (aref payload pos) (ldb (byte 8 0) (length exts))) (incf pos)
      (replace payload exts :start1 pos))
    (encode-handshake +handshake-new-session-ticket+ payload)))

(defun decode-new-session-ticket (payload)
  "Decode NewSessionTicket payload (without handshake header).
Returns plist (:lifetime :age-add :nonce :ticket)."
  (let ((pos 0))
    (let ((lifetime (logior (ash (aref payload pos) 24)
                            (ash (aref payload (+ pos 1)) 16)
                            (ash (aref payload (+ pos 2)) 8)
                            (aref payload (+ pos 3)))))
      (incf pos 4)
      (let ((age-add (subseq payload pos (+ pos 4))))
        (incf pos 4)
        (let ((nonce-len (aref payload pos)))
          (incf pos)
          (let ((nonce (subseq payload pos (+ pos nonce-len))))
            (incf pos nonce-len)
            (let ((ticket-len (logior (ash (aref payload pos) 8)
                                      (aref payload (+ pos 1)))))
              (incf pos 2)
              (let ((ticket (subseq payload pos (+ pos ticket-len))))
                (incf pos ticket-len)
                (let ((exts (and (< pos (length payload))
                                 (parse-tls13-extensions payload pos))))
                  (list :lifetime lifetime
                        :age-add age-add
                        :nonce nonce
                        :ticket ticket
                        :early-data-max (getf exts :early-data-max)))))))))))

(defun encode-certificate-verify (algorithm signature)
  "Encode CertificateVerify message (TLS 1.3).
ALGORITHM is a 2-byte signature algorithm ID.
SIGNATURE is the raw signature bytes."
  (let* ((sig-len (length signature))
         (payload (make-array (+ 2 2 sig-len) :element-type '(unsigned-byte 8))))
    ;; Algorithm
    (setf (aref payload 0) (logand (ash algorithm -8) #xFF))
    (setf (aref payload 1) (logand algorithm #xFF))
    ;; Signature length (2 bytes)
    (setf (aref payload 2) (logand (ash sig-len -8) #xFF))
    (setf (aref payload 3) (logand sig-len #xFF))
    ;; Signature
    (replace payload signature :start1 4)
    (encode-handshake +handshake-certificate-verify+ payload)))

(defun encode-client-key-exchange (public-key)
  "Encode ClientKeyExchange message. For ECDHE, PUBLIC-KEY is the raw 65-byte point."
  (let ((payload (make-array (+ 1 (length public-key))
                             :element-type '(unsigned-byte 8))))
    ;; Public key length (1 byte for ECDHE)
    (setf (aref payload 0) (length public-key))
    (replace payload public-key :start1 1)
    (encode-handshake +handshake-client-key-exchange+ payload)))

(defun encode-client-key-exchange-rsa (encrypted-pms)
  "Encode ClientKeyExchange for RSA key exchange.
ENCRYPTED-PMS is the RSA-encrypted PreMasterSecret (raw ciphertext).
Format: 2-byte length prefix + encrypted data (RFC 5246 Section 7.4.7.1)."
  (let* ((len (length encrypted-pms))
         (payload (make-array (+ 2 len) :element-type '(unsigned-byte 8))))
    (setf (aref payload 0) (logand (ash len -8) #xFF))
    (setf (aref payload 1) (logand len #xFF))
    (replace payload encrypted-pms :start1 2)
    (encode-handshake +handshake-client-key-exchange+ payload)))

(defun encode-change-cipher-spec ()
  "Encode ChangeCipherSpec message payload (1 byte)."
  #(#x01))

(defun encode-finished (verify-data)
  "Encode Finished message."
  (encode-handshake +handshake-finished+ verify-data))

;;; ALPN (Application-Layer Protocol Negotiation, RFC 7301)

(defun encode-sni (hostname)
  "Encode Server Name Indication extension (RFC 6066 Section 3).
HOSTNAME is a string like \"example.com\"."
  (let* ((name-bytes (flexi-streams:string-to-octets hostname :external-format :utf-8))
         (name-len (length name-bytes))
         ;; server_name extension: ext_type(2) + ext_len(2) + list_len(2) + name_type(1) + name_len(2) + name
         (ext-data-len (+ 2 1 2 name-len))
         (payload (make-array (+ 2 2 ext-data-len) :element-type '(unsigned-byte 8)))
         (pos 0))
    ;; Extension type: server_name (0x0000)
    (setf (aref payload pos) #x00) (incf pos)
    (setf (aref payload pos) #x00) (incf pos)
    ;; Extension length
    (setf (aref payload pos) (logand (ash ext-data-len -8) #xFF)) (incf pos)
    (setf (aref payload pos) (logand ext-data-len #xFF)) (incf pos)
    ;; Server name list length
    (setf (aref payload pos) (logand (ash (+ 1 2 name-len) -8) #xFF)) (incf pos)
    (setf (aref payload pos) (logand (+ 1 2 name-len) #xFF)) (incf pos)
    ;; Server name type: host_name (0x00)
    (setf (aref payload pos) #x00) (incf pos)
    ;; Server name length
    (setf (aref payload pos) (logand (ash name-len -8) #xFF)) (incf pos)
    (setf (aref payload pos) (logand name-len #xFF)) (incf pos)
    ;; Server name
    (replace payload name-bytes :start1 pos)
    payload))

(defun encode-alpn (protocols)
  "Encode ALPN extension. PROTOCOLS is a list of strings.
Builds the protocol list (length-prefixed UTF-8) with a single pass
using a fill-pointer vector, then prepends the 2-byte list-length and
the 4-byte extension header (type 0x0010, ext_data_len). Faster than
the previous two-pass version with flexi-streams:string-to-octets."
  (let* ((proto-data
           (loop with v = (make-array 0 :element-type (quote (unsigned-byte 8))
                                            :adjustable t :fill-pointer 0)
                 for proto in protocols
                 do (vector-push-extend (length proto) v)
                    (loop for ch across proto
                          do (vector-push-extend (char-code ch) v))
                 finally (return v)))
         (proto-data-len (fill-pointer proto-data))
         (ext-data-len (+ 2 proto-data-len))
         (payload (make-array (+ 2 2 ext-data-len) :element-type (quote (unsigned-byte 8)))))
    (setf (aref payload 0) #x00
          (aref payload 1) #x10
          (aref payload 2) (logand (ash ext-data-len -8) #xFF)
          (aref payload 3) (logand ext-data-len #xFF)
          (aref payload 4) (logand (ash proto-data-len -8) #xFF)
          (aref payload 5) (logand proto-data-len #xFF))
    (replace payload proto-data :start1 6)
    payload))

(defun decode-alpn (payload)
  "Decode ALPN extension. Returns list of protocol strings.

Delegates to DECODE-ALPN-EXTENSION, which bounds-checks every length: this
used to walk the lengths raw, so a truncated extension failed with an array
error instead of decoding what is there."
  (if (< (length payload) 4)
      nil
      (decode-alpn-extension payload 4 (- (length payload) 4))))

(defun decode-handshake (bytes &optional (offset 0))
  "Decode handshake message. Returns (values msg-type payload)."
  (when (< (length bytes) (+ offset 4))
    (return-from decode-handshake (values nil nil)))
  (let ((msg-type (aref bytes offset))
        (length (logior (ash (aref bytes (+ offset 1)) 16)
                        (ash (aref bytes (+ offset 2)) 8)
                        (aref bytes (+ offset 3)))))
    (when (< (length bytes) (+ offset 4 length))
      (return-from decode-handshake (values nil nil)))
    (let ((payload (make-array length :element-type '(unsigned-byte 8))))
      (when (> length 0)
        (replace payload bytes :start1 0 :start2 (+ offset 4) :end2 (+ offset 4 length)))
      (values msg-type payload))))

;;; TLS 1.3 extension/message parsing

(defun %parse-key-share-client-hello (payload pos ext-len)
  "Parse ClientHello key_share extension: u16-length vector of entries.
Returns (values entries-alist new-pos)."
  (let* ((ch-style-p (= (logior (ash (aref payload pos) 8)
                                (aref payload (1+ pos)))
                        (- ext-len 2)))
         (entries nil)
         (entry-end (+ pos ext-len (if ch-style-p -2 0))))
    (when ch-style-p (incf pos 2))
    (loop while (< pos entry-end)
          do (let ((group (logior (ash (aref payload pos) 8)
                                  (aref payload (1+ pos))))
                   (ke-len (logior (ash (aref payload (+ pos 2)) 8)
                                   (aref payload (+ pos 3)))))
               (incf pos 4)
               (let ((key-exchange
                      (make-array ke-len :element-type '(unsigned-byte 8))))
                 (replace key-exchange payload
                          :start1 0 :start2 pos :end2 (+ pos ke-len))
                 (incf pos ke-len)
                 (push (cons group key-exchange) entries))))
    (values (nreverse entries) pos)))

(defun %parse-alpn-extension (payload pos list-len)
  "Parse ALPN protocol name list. Returns (values protocols new-pos)."
  (let ((list-end (+ pos list-len)) (protocols nil))
    (loop while (< pos list-end)
          do (let ((proto-len (aref payload pos)))
               (incf pos)
               (when (<= (+ pos proto-len) list-end)
                 (push (flexi-streams:octets-to-string
                        (subseq payload pos (+ pos proto-len))
                        :external-format :utf-8)
                       protocols))
               (incf pos proto-len)))
    (values (nreverse protocols) pos)))

;; --- Extension parsers ---
;; Each parser takes (payload pos ext-len result) and returns (values new-pos new-result).
;; All advance pos by ext-len unless they handle a sub-format.
;; NOTE: (setf (getf result :key) val) conses a new plist when the key is
;; absent, so the parser must return the updated RESULT — the caller must
;; capture it. Returning only POS loses the extension data (the regression in
;; rev 118).

(defun %parse-ext-skip (payload pos ext-len result)
  (declare (ignore payload))
  (values (+ pos ext-len) result))

(defun %parse-status-request (payload pos ext-len result)
  (declare (ignore payload))
  (setf (getf result :status-request) t)
  (values (+ pos ext-len) result))

(defun %parse-ech-extension (payload pos ext-len result)
  "Parse encrypted_client_hello in a ClientHello, ServerHello or HRR.
RFC 9849 Section 5 uses one extension type with three shapes: an outer
ClientHello payload, a one-byte inner marker, and an eight-byte HRR
confirmation."
  (cond
    ((= ext-len 8)
     (setf (getf result :ech-confirmation)
           (subseq payload pos (+ pos 8))))
    ((and (> ext-len 0) (= (aref payload pos) 0))
     (let ((decoded
             (ignore-errors
               (cl-ssl.ech:decode-ech-outer-extension-data
                (subseq payload pos (+ pos ext-len))))))
       (when (eq (getf decoded :type) :outer)
         (let* ((enc (getf decoded :enc))
                (payload-offset (+ pos 1 4 1 2 (length enc) 2)))
           (setf (getf result :ech-outer)
                 (append decoded
                         (list :payload-offset payload-offset
                               :payload-length
                               (length (getf decoded :payload))
                               :value-offset pos)))))))
    ((and (> ext-len 0) (= (aref payload pos) 1))
     (setf (getf result :ech-inner) t)))
  (values (+ pos ext-len) result))

(defun %parse-early-data (payload pos ext-len result)
  "early_data is empty in ClientHello/EncryptedExtensions and carries a
uint32 maximum in NewSessionTicket."
  (cond
    ((zerop ext-len)
     (setf (getf result :early-data) t))
    ((= ext-len 4)
     (setf (getf result :early-data-max)
           (logior (ash (aref payload pos) 24)
                   (ash (aref payload (+ pos 1)) 16)
                   (ash (aref payload (+ pos 2)) 8)
                   (aref payload (+ pos 3))))))
  (values (+ pos ext-len) result))

(defun %parse-supported-versions (payload pos ext-len result)
  (cond ((= ext-len 2)
         (setf (getf result :supported-version) (%be16 payload pos))
         (values (+ pos 2) result))
        (t
         (let* ((num-versions (ash (aref payload pos) -1))
                (p (+ pos 1))
                (versions nil))
           (dotimes (i num-versions)
             (push (logior (ash (aref payload p) 8) (aref payload (1+ p))) versions)
             (incf p 2))
           (setf (getf result :supported-versions) (nreverse versions))
           (values p result)))))

(defun %parse-key-share (payload pos ext-len result)
  (if (= ext-len 2)
      (progn
        (setf (getf result :hrr-group)
              (logior (ash (aref payload pos) 8) (aref payload (1+ pos))))
        (values (+ pos 2) result))
      (multiple-value-bind (entries new-pos)
          (%parse-key-share-client-hello payload pos ext-len)
        (setf (getf result :key-share) entries)
        (values new-pos result))))

(defun %parse-sig-algs (payload pos ext-len result)
  (declare (ignore ext-len))
  (let* ((list-len (%be16 payload pos))
         (p (+ pos 2))
         (algos nil))
    (dotimes (i (ash list-len -1))
      (push (%be16 payload p) algos)
      (incf p 2))
    (setf (getf result :signature-algorithms) (nreverse algos))
    (values p result)))

(defun %parse-psk-modes (payload pos ext-len result)
  (declare (ignore ext-len))
  (let* ((modes-len (aref payload pos))
         (p (+ pos 1))
         (modes nil))
    (dotimes (i modes-len)
      (push (aref payload p) modes)
      (incf p))
    (setf (getf result :psk-modes) (nreverse modes))
    (values p result)))

(defun %parse-psk (payload pos ext-len result)
  (if (= ext-len 2)
      (progn
        (setf (getf result :pre-shared-key-selected)
              (logior (ash (aref payload pos) 8) (aref payload (1+ pos))))
        (values (+ pos 2) result))
      (progn
        (setf (getf result :pre-shared-key)
              (parse-pre-shared-key-client payload pos ext-len))
        (values (+ pos ext-len) result))))

(defun %parse-server-name (payload pos ext-len result)
  "Parse a server_name extension body and record its host_name.
The list is a 2-byte length, then entries of name_type, 2-byte length and
name.  Only the first host_name is the one a server may use; RFC 6066
forbids more than one of the same type.  Always advances exactly EXT-LEN."
  (let ((end (+ pos ext-len))
        (p (+ pos 2))
        (name nil))
    (when (>= ext-len 2)
      (loop while (< (+ p 3) end)
            do (let ((type (aref payload p))
                     (len (%be16 payload (+ p 1))))
                 (incf p 3)
                 (when (> (+ p len) end)
                   (return))
                 (when (and (= type 0) (null name))
                   (setf name (flexi-streams:octets-to-string
                               (subseq payload p (+ p len))
                               :external-format :utf-8)))
                 (incf p len))))
    (when name
      (setf (getf result :server-name) name))
    (values end result)))

(defun %parse-alpn (payload pos ext-len result)
  "Parse an ALPN extension body. Returns (values new-pos new-result).
Always advances exactly EXT-LEN bytes: the loop in parse-tls13-extensions
relies on that, and re-deriving the end from the inner list length let a
mismatched length field shift every following extension."
  (let* ((has-list-len (>= ext-len 2))
         (list-len (if has-list-len (%be16 payload pos) 0))
         (p (if has-list-len (+ pos 2) pos)))
    (multiple-value-bind (protocols ignored)
        (%parse-alpn-extension payload p list-len)
      (declare (ignore ignored))
      (setf (getf result :alpn) protocols)
      (values (+ pos ext-len) result))))

(defvar *tls13-ext-parsers*
  `((,+ext-status-request+ . ,#'%parse-status-request)
    (,+ext-supported-versions+ . ,#'%parse-supported-versions)
    (,+ext-early-data+ . ,#'%parse-early-data)
    (,+ext-key-share+ . ,#'%parse-key-share)
    (,+ext-signature-algorithms+ . ,#'%parse-sig-algs)
    (,+ext-psk-key-exchange-modes+ . ,#'%parse-psk-modes)
    (,+ext-pre-shared-key+ . ,#'%parse-psk)
    (,+ext-server-name+ . ,#'%parse-server-name)
    (,+ext-application-layer-protocol-negotiation+ . ,#'%parse-alpn)
    (,+ext-encrypted-client-hello+ . ,#'%parse-ech-extension)))

(defun parse-tls13-extensions (payload pos &optional (end (length payload)))
  "Parse extensions from payload. Returns plist with :supported-versions, :key-share, :alpn, etc."
  (when (>= pos end) (return-from parse-tls13-extensions nil))
  (let ((ext-total-len (%be16 payload pos))
        (result nil))
    (incf pos 2)
    (let ((ext-end (+ pos ext-total-len)))
      (loop while (< pos ext-end)
            do (let ((ext-type (%be16 payload pos))
                     (ext-len (logior (ash (aref payload (+ pos 2)) 8)
                                       (aref payload (+ pos 3)))))
                 (incf pos 4)
                 (let ((parser (or (cdr (assoc ext-type *tls13-ext-parsers*))
                                  #'%parse-ext-skip)))
                   (multiple-value-bind (new-pos new-result)
                       (funcall parser payload pos ext-len result)
                     (setf pos new-pos
                           result new-result)))))
      result)))

(defun parse-tls13-key-share (payload group)
  "Parse key_share extension and extract key for specific GROUP. Returns key bytes or NIL."
  (let ((entries (getf payload :key-share)))
    (when entries
      (cdr (assoc group entries :test #'=)))))

(defun parse-server-hello-extensions (payload pos)
  "Parse ServerHello extensions starting at POS. Returns ALPN string or NIL."
  (when (>= pos (length payload)) (return-from parse-server-hello-extensions nil))
  (let ((ext-total-len (%be16 payload pos)))
    (incf pos 2)
    (let ((ext-end (+ pos ext-total-len))
          (alpn nil))
      (loop while (< pos ext-end)
            do (let ((ext-type (%be16 payload pos))
                     (ext-len (logior (ash (aref payload (+ pos 2)) 8) (aref payload (+ pos 3)))))
                 (incf pos 4)
                 (if (= ext-type #x0010)
                     (let ((list-len (%be16 payload pos)))
                       (incf pos 2)
                       (when (< pos (+ pos list-len))
                         (let ((proto-len (aref payload pos)))
                           (incf pos)
                           (setf alpn (flexi-streams:octets-to-string
                                       (subseq payload pos (+ pos proto-len))
                                       :external-format :utf-8))
                           (incf pos proto-len))))
                     (incf pos ext-len))))
      alpn)))

(defun decode-server-hello (payload)
  "Decode ServerHello payload. Returns plist including TLS 1.3 extension data."
  (let ((pos 0))
    (incf pos 2) ; version
    (let ((server-random (make-array 32 :element-type '(unsigned-byte 8))))
      (replace server-random payload :start1 0 :start2 pos :end2 (+ pos 32))
      (incf pos 32)
      (let ((session-id-len (aref payload pos)))
        (incf pos) (incf pos session-id-len)
        (let ((cipher-suite (%be16 payload pos)))
          (incf pos 2)
          (let ((compression (aref payload pos)))
            (incf pos)
            (let ((exts (parse-tls13-extensions payload pos)))
              (list :server-random server-random
                    :cipher-suite cipher-suite
                    :compression compression
                    :alpn (first (getf exts :alpn))
                    :supported-version (or (getf exts :supported-version)
                                           (first (getf exts :supported-versions)))
                    :key-share (first (getf exts :key-share))
                    :hrr-group (getf exts :hrr-group)
                    :ech-confirmation (getf exts :ech-confirmation)
                    :pre-shared-key-selected (getf exts :pre-shared-key-selected)))))))))

(defun parse-client-hello-extensions (payload pos)
  "Parse ClientHello extensions. Returns (values alpn extensions)."
  (when (>= pos (length payload)) (return-from parse-client-hello-extensions (values nil nil)))
  (let ((ext-total-len (%be16 payload pos)))
    (incf pos 2)
    (let ((ext-end (+ pos ext-total-len))
          (extensions nil)
          (alpn nil))
      (loop while (< pos ext-end)
            do (let ((ext-type (%be16 payload pos))
                     (ext-len (logior (ash (aref payload (+ pos 2)) 8) (aref payload (+ pos 3)))))
                 (incf pos 4)
                 (when (= ext-type #x0010)
                   (setf alpn (decode-alpn-extension payload pos ext-len)))
                 (incf pos ext-len)
                 (push (list ext-type ext-len) extensions)))
      (values alpn (nreverse extensions)))))

(defun decode-client-hello (payload)
  "Decode ClientHello payload."
  (let ((pos 0))
    (let ((major (aref payload pos))
          (minor (aref payload (1+ pos))))
      (incf pos 2)
      (let ((client-random (make-array 32 :element-type '(unsigned-byte 8))))
        (replace client-random payload :start1 0 :start2 pos :end2 (+ pos 32))
        (incf pos 32)
        (let* ((session-id-len (aref payload pos))
               (session-id (make-array session-id-len :element-type '(unsigned-byte 8))))
          (incf pos)
          (replace session-id payload :start1 0 :start2 pos :end2 (+ pos session-id-len))
          (incf pos session-id-len)
          (let ((cipher-suites-len (%be16 payload pos)))
            (incf pos 2)
            (let ((cipher-suites (make-array cipher-suites-len :element-type '(unsigned-byte 8))))
              (replace cipher-suites payload :start1 0 :start2 pos :end2 (+ pos cipher-suites-len))
              (incf pos cipher-suites-len)
              (let ((comp-len (aref payload pos)))
                (incf pos) (incf pos comp-len)
                (let ((exts (parse-tls13-extensions payload pos)))
                  (list :version (logior (ash major 8) minor)
                        :client-random client-random
                        :session-id session-id
                        :cipher-suites cipher-suites
                        :extensions exts
                        :supported-versions (getf exts :supported-versions)
                        :key-shares (getf exts :key-share)
                        :signature-algorithms (getf exts :signature-algorithms)
                        :pre-shared-key (getf exts :pre-shared-key)
                        :psk-modes (getf exts :psk-modes)
                        :server-name (getf exts :server-name)
                        :ech-outer (getf exts :ech-outer)
                        :ech-inner (getf exts :ech-inner)
                        :early-data (getf exts :early-data)
                        :early-data-max (getf exts :early-data-max)
                        ;; RFC 7301 3.2: the ClientHello carries the list the
                        ;; client offers and the server picks from it, so this is
                        ;; the whole list. The ServerHello carries one protocol,
                        ;; and that is the other end of the negotiation.
                        :alpn (getf exts :alpn)))))))))))
(defun client-hello-raw-extensions (body)
  "Split a ClientHello body into its fields and raw extensions.
Returns (VALUES EXTENSIONS FIELDS END), where EXTENSIONS is a list of
\(TYPE . VALUE) in wire order and END is the offset just past the extension
block.  ECH needs the raw values to reconstruct ClientHelloInner."
  (let ((pos 0))
    (let ((version (%be16 body pos)))
      (incf pos 2)
      (let ((random (subseq body pos (+ pos 32))))
        (incf pos 32)
        (let ((sid-len (aref body pos)))
          (incf pos)
          (let ((session-id (subseq body pos (+ pos sid-len))))
            (incf pos sid-len)
            (let ((cs-len (%be16 body pos)))
              (incf pos 2)
              (let ((cipher-suites (subseq body pos (+ pos cs-len))))
                (incf pos cs-len)
                (let ((comp-len (aref body pos)))
                  (incf pos)
                  (let ((compression (subseq body pos (+ pos comp-len))))
                    (incf pos comp-len)
                    (let ((ext-len (%be16 body pos)))
                      (incf pos 2)
                      (let ((ext-end (+ pos ext-len))
                            (entries nil))
                        (loop while (< pos ext-end)
                              do (let ((type (%be16 body pos))
                                       (len (%be16 body (+ pos 2))))
                                   (incf pos 4)
                                   (push (cons type (subseq body pos (+ pos len)))
                                         entries)
                                   (incf pos len)))
                        (values (nreverse entries)
                                (list :version version
                                      :random random
                                      :session-id session-id
                                      :cipher-suites cipher-suites
                                      :compression compression)
                                ext-end)))))))))))))

(defun %ech-resolve-outer-extensions (inner-entries outer-entries)
  "Replace ech_outer_extensions in INNER-ENTRIES with OUTER-ENTRIES."
  (let ((outer-map (make-hash-table :test #'eql)))
    (dolist (entry outer-entries)
      (setf (gethash (car entry) outer-map) (cdr entry)))
    (let ((referenced nil)
          (saw-outer-extensions nil)
          (result nil))
      (dolist (entry inner-entries)
        (if (= (car entry) +ext-ech-outer-extensions+)
            (let ((value (cdr entry)))
              (when saw-outer-extensions
                (error "ECH: more than one ech_outer_extensions"))
              (setf saw-outer-extensions t)
              (unless (zerop (mod (length value) 2))
                (error "ECH: odd ech_outer_extensions length"))
              (loop for i from 0 below (length value) by 2
                    do (let ((type (logior (ash (aref value i) 8)
                                           (aref value (1+ i)))))
                         (when (or (member type referenced)
                                   (= type +ext-ech-outer-extensions+)
                                   (= type +ext-encrypted-client-hello+))
                           (error "ECH: invalid outer extension reference ~D"
                                  type))
                         (let ((outer-value (gethash type outer-map)))
                           (unless outer-value
                             (error "ECH: missing outer extension ~D" type))
                           (push (cons type outer-value) result)
                           (push type referenced)))))
            (push entry result)))
      ;; The referenced extensions must appear in the same relative order in
      ;; ClientHelloOuter, or an attacker could reorder the reconstructed inner.
      (let ((outer-order
              (loop for entry in outer-entries
                    when (member (car entry) referenced)
                      collect (car entry))))
        (unless (equal outer-order (reverse referenced))
          (error "ECH: outer_extensions order mismatch")))
      (nreverse result))))

(defun reconstruct-ech-client-hello-inner (outer-body inner-body)
  "Turn an EncodedClientHelloInner into the ClientHelloInner the server uses.
Copies the outer legacy_session_id and resolves ech_outer_extensions.
Returns the reconstructed ClientHello body."
  (multiple-value-bind (inner-entries inner-fields inner-end)
      (client-hello-raw-extensions inner-body)
    (unless (every #'zerop (subseq inner-body inner-end))
      (error "ECH: ClientHelloInner padding is not zero"))
    (multiple-value-bind (outer-entries outer-fields)
        (client-hello-raw-extensions outer-body)
      (declare (ignore outer-fields))
      (let* ((resolved
               (%ech-resolve-outer-extensions inner-entries outer-entries))
             (state (make-handshake-state
                     :version (getf inner-fields :version)
                     :client-random (getf inner-fields :random)
                     :session-id (getf outer-fields :session-id)))
             (extensions
               (mapcar (lambda (entry)
                         (encode-extension (car entry) (cdr entry)))
                       resolved))
             (ext-len (reduce #'+ extensions :key #'length
                              :initial-value 0)))
        (encode-client-hello-payload
         state
         (getf inner-fields :cipher-suites)
         (getf inner-fields :compression)
         extensions
         ext-len)))))

(defun decode-alpn-extension (payload offset length)
  "Decode ALPN extension from payload at offset. Returns list of protocol strings."
  (let ((pos offset)
        (end (+ offset length))
        (protocols nil))
    ;; Protocol list length (2 bytes)
    (when (< (+ pos 2) end)
      (let ((list-len (logior (ash (aref payload pos) 8)
                              (aref payload (1+ pos)))))
        (incf pos 2)
        (let ((list-end (+ pos list-len)))
          (loop while (< pos list-end)
                do (let ((proto-len (aref payload pos)))
                     (incf pos)
                     (when (<= (+ pos proto-len) list-end)
                       (let ((proto-bytes (make-array proto-len :element-type '(unsigned-byte 8))))
                         (replace proto-bytes payload :start1 0 :start2 pos :end2 (+ pos proto-len))
                         (push (flexi-streams:octets-to-string proto-bytes :external-format :utf-8)
                               protocols))
                     (incf pos proto-len))))))
    (nreverse protocols))))

;;; State transitions

(defun transition-state (state new-state)
  "Transition handshake state."
  (setf (handshake-state-state state) new-state)
  state)

;;; ALPN negotiation

(defun negotiate-alpn (client-alpn server-alpn)
  "Negotiate ALPN protocol. Returns matched protocol or NIL."
  (when (and client-alpn server-alpn)
    (dolist (server-proto server-alpn)
      (when (member server-proto client-alpn :test #'string=)
        (return server-proto)))))

;;; ServerHello extensions

(defun server-hello-key-share-extension (tls13-key-share)
  "server key_share in ServerHello form. For HRR the key is empty and we
emit just the 2-byte selected group, as OpenSSL does."
  (if (zerop (length (cdr tls13-key-share)))
      (encode-extension +ext-key-share+
                        (vector (ldb (byte 8 8) (car tls13-key-share))
                                (ldb (byte 8 0) (car tls13-key-share))))
      (encode-key-share-extension (list tls13-key-share) t)))

(defun server-hello-common-extensions (alpn-protocol psk-accepted tls13-p)
  "The ServerHello extensions that are not TLS 1.3 specific, in wire order."
  (let ((exts nil))
    ;; RFC 5746 secure renegotiation, server hello form: one zero byte.
    ;; Not permitted in a TLS 1.3 ServerHello.
    (unless tls13-p
      (push (encode-extension #xff01 (vector 0)) exts))
    (when alpn-protocol
      (push (encode-alpn-extension-for-server-hello alpn-protocol) exts))
    (when psk-accepted
      (push (encode-pre-shared-key-extension-server 0) exts))
    (nreverse exts)))

(defun server-hello-tls13-extensions (tls13-key-share)
  "supported_versions confirming TLS 1.3, then the server key share."
  (list (encode-extension +ext-supported-versions+ (vector #x03 #x04))
        (server-hello-key-share-extension tls13-key-share)))

(defun encode-server-hello-extensions (alpn-protocol &optional tls13-key-share
                                                              psk-accepted)
  "Encode ServerHello extensions. Returns raw extension TLVs without length prefix,
or NIL when there are none.
ALPN-PROTOCOL is the selected protocol, if any.
TLS13-KEY-SHARE is (group . key-exchange) for TLS 1.3.
PSK-ACCEPTED adds the pre_shared_key extension selecting identity 0."
  ;; No ALPN here for TLS 1.3: RFC 8446 4.2 carries the selection in
  ;; EncryptedExtensions, and repeating it in the ServerHello makes strict
  ;; peers reject the ServerHello (OpenSSL: bad extension). TLS 1.2 and below
  ;; keep it here, where it belongs for them.
  (let ((exts (append (server-hello-common-extensions
                       (unless tls13-key-share alpn-protocol)
                       psk-accepted (and tls13-key-share t))
                      (when tls13-key-share
                        (server-hello-tls13-extensions tls13-key-share)))))
    (when exts (%ub8-vector exts))))

(defun encode-alpn-extension-for-server-hello (protocol)
  "Encode ALPN extension for ServerHello with the single selected protocol.
The ClientHello encoder already builds the wire form correctly, and a
ServerHello list is the same shape with a single entry, so share it rather
than hand-rolling the length fields a second time."
  (encode-alpn (list protocol)))
