(in-package #:cl-ssl.handshake)

;;; TLS handshake protocol (RFC 5246 Section 7)

;;; Handshake types
(defconstant +handshake-client-hello+       1)
(defconstant +handshake-server-hello+       2)
(defconstant +handshake-certificate+        11)
(defconstant +handshake-server-key-exchange+ 12)
(defconstant +handshake-server-hello-done+  14)
(defconstant +handshake-client-key-exchange+ 16)
(defconstant +handshake-change-cipher-spec+ 255)  ;; Not really a handshake
(defconstant +handshake-finished+           20)

;;; Cipher suites
(defconstant +tls-rsa-with-aes-128-cbc-sha+          #x002F)
(defconstant +tls-rsa-with-aes-256-cbc-sha+          #x0035)
(defconstant +tls-rsa-with-aes-128-cbc-sha256+       #x003C)
(defconstant +tls-rsa-with-aes-128-gcm-sha256+       #x009C)
(defconstant +tls-rsa-with-aes-256-gcm-sha384+       #x009D)
(defconstant +tls-ecdhe-rsa-with-aes-128-cbc-sha+    #xC013)
(defconstant +tls-ecdhe-rsa-with-aes-256-cbc-sha+    #xC014)
(defconstant +tls-ecdhe-rsa-with-aes-128-cbc-sha256+ #xC027)
(defconstant +tls-ecdhe-rsa-with-aes-128-gcm-sha256+ #xC02F)
(defconstant +tls-ecdhe-rsa-with-aes-256-gcm-sha384+ #xC030)
(defconstant +tls-ecdhe-ecdsa-with-aes-128-gcm-sha256+ #xC02B)
(defconstant +tls-ecdhe-ecdsa-with-aes-256-gcm-sha384+ #xC02C)

;;; Compression methods
(defconstant +compression-null+ 0)

;;; TLS versions
(defconstant +tls-version-1-2+ #x0303)

(defstruct handshake-state
  state                          ; :init, :client-hello-sent, :server-hello-received, etc.
  version                        ; negotiated version
  cipher-suite                   ; negotiated cipher suite
  compression                    ; negotiated compression
  session-id                     ; session ID
  client-random                  ; 32 bytes
  server-random                  ; 32 bytes
  master-secret                  ; 48 bytes
  key-material                   ; derived key material
  server-certificate              ; parsed server certificate
  server-key-pub                 ; server public key
  private-key                    ; client private key
  shared-secret                  ; ECDH shared secret
  pending-write-state            ; pending encryption state
  pending-read-state             ; pending decryption state
  write-state                    ; active write state
  read-state                     ; active read state
  handshake-messages            ; concatenation of handshake messages
  negotiated-alpn)               ; negotiated ALPN protocol string

(defstruct cipher-state
  key
  iv
  mac-key
  encryption-key
  sequence-number
  pending-p)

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
   :handshake-messages (make-array 0 :element-type '(unsigned-byte 8) :adjustable t)))

;;; Message encoding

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

(defun encode-client-hello (state)
  "Encode ClientHello message."
  (let* ((session-id-len 0)
         (cipher-suites (if (handshake-state-cipher-suite state)
                            (handshake-state-cipher-suite state)
                            #(#x00 #x2F #x00 #x35 #x00 #x3C   ;; RSA suites
                              #xC0 #x13 #xC0 #x14              ;; ECDHE-RSA CBC
                              #xC0 #x27 #xC0 #x2F #xC0 #x30))) ;; ECDHE-RSA GCM
         (compression #(#x00))
         (extensions (if (handshake-state-negotiated-alpn state)
                         (list (encode-alpn (list (handshake-state-negotiated-alpn state))))
                         nil))
         (ext-len (loop for ext in extensions sum (length ext))))
    (let ((payload (make-array (+ 2         ;; client version
                                   32        ;; client random
                                   1         ;; session ID length
                                   session-id-len
                                   2         ;; cipher suites length
                                   (length cipher-suites)
                                   1         ;; compression methods length
                                   (length compression)
                                   (if extensions (+ 2 ext-len) 0))
                                :element-type '(unsigned-byte 8)))
          (pos 0))
      ;; Client version
      (setf (aref payload pos) #x03) (incf pos)
      (setf (aref payload pos) #x03) (incf pos)  ;; TLS 1.2
      ;; Client random
      (replace payload (handshake-state-client-random state) :start1 pos)
      (incf pos 32)
      ;; Session ID
      (setf (aref payload pos) session-id-len) (incf pos)
      ;; Cipher suites
      (setf (aref payload pos) (logand (ash (length cipher-suites) -8) #xFF))
      (setf (aref payload (1+ pos)) (logand (length cipher-suites) #xFF))
      (incf pos 2)
      (replace payload cipher-suites :start1 pos)
      (incf pos (length cipher-suites))
      ;; Compression
      (setf (aref payload pos) (length compression))
      (incf pos)
      (replace payload compression :start1 pos)
      (incf pos (length compression))
      ;; Extensions
      (when extensions
        (setf (aref payload pos) (logand (ash ext-len -8) #xFF)) (incf pos)
        (setf (aref payload pos) (logand ext-len #xFF)) (incf pos)
        (dolist (ext extensions)
          (replace payload ext :start1 pos)
          (incf pos (length ext))))
      (encode-handshake +handshake-client-hello+ payload))))

(defun encode-server-hello (state)
  "Encode ServerHello message. Uses negotiated-alpn from state if set."
  (let ((session-id (or (handshake-state-session-id state)
                        (cl-ssl.crypto:generate-random-bytes 32)))
        (cipher-suite-bytes (encode-cipher-suite (handshake-state-cipher-suite state)))
        (extensions-bytes (encode-server-hello-extensions
                           (handshake-state-negotiated-alpn state))))
    (let ((payload (make-array (+ 2         ;; version
                                   32        ;; server random
                                   1         ;; session ID length
                                   (length session-id)
                                   2         ;; cipher suite
                                   1         ;; compression method
                                   (if extensions-bytes
                                       (+ 2 (length extensions-bytes))
                                       0))
                                :element-type '(unsigned-byte 8)))
          (pos 0))
      (setf (aref payload pos) #x03) (incf pos)
      (setf (aref payload pos) #x03) (incf pos)
      (replace payload (handshake-state-server-random state) :start1 pos)
      (incf pos 32)
      (setf (aref payload pos) (length session-id))
      (incf pos)
      (replace payload session-id :start1 pos)
      (incf pos (length session-id))
      (replace payload cipher-suite-bytes :start1 pos)
      (incf pos 2)
      (setf (aref payload pos) #x00) (incf pos)
      (when extensions-bytes
        (setf (aref payload pos) (logand (ash (length extensions-bytes) -8) #xFF)) (incf pos)
        (setf (aref payload pos) (logand (length extensions-bytes) #xFF)) (incf pos)
        (replace payload extensions-bytes :start1 pos))
      (encode-handshake +handshake-server-hello+ payload))))

(defun encode-cipher-suite (suite)
  "Encode cipher suite to 2 bytes."
  (vector (logand (ash suite -8) #xFF)
          (logand suite #xFF)))

(defun encode-certificate (cert-bytes)
  "Encode Certificate message."
  (let ((payload (make-array (+ 3 (length cert-bytes))
                             :element-type '(unsigned-byte 8))))
    ;; Certificate chain length
    (setf (aref payload 0) (logand (ash (length cert-bytes) -16) #xFF))
    (setf (aref payload 1) (logand (ash (length cert-bytes) -8) #xFF))
    (setf (aref payload 2) (logand (length cert-bytes) #xFF))
    (replace payload cert-bytes :start1 3)
    (encode-handshake +handshake-certificate+ payload)))

(defun encode-server-key-exchange (params)
  "Encode ServerKeyExchange message."
  (encode-handshake +handshake-server-key-exchange+ params))

(defun encode-server-hello-done ()
  "Encode ServerHelloDone message."
  (encode-handshake +handshake-server-hello-done+ #()))

(defun encode-client-key-exchange (public-key)
  "Encode ClientKeyExchange message."
  (let ((payload (make-array (+ 1 (length public-key))
                             :element-type '(unsigned-byte 8))))
    ;; Public key length
    (setf (aref payload 0) (length public-key))
    (replace payload public-key :start1 1)
    (encode-handshake +handshake-client-key-exchange+ payload)))

(defun encode-change-cipher-spec ()
  "Encode ChangeCipherSpec message payload (1 byte)."
  #(#x01))

(defun encode-finished (verify-data)
  "Encode Finished message."
  (encode-handshake +handshake-finished+ verify-data))

;;; ALPN (Application-Layer Protocol Negotiation, RFC 7301)

(defun encode-alpn (protocols)
  "Encode ALPN extension. PROTOCOLS is a list of strings."
  (let* ((proto-data-len (loop for p in protocols
                               sum (+ 1 (length (flexi-streams:string-to-octets
                                                p :external-format :utf-8)))))
         (ext-data-len (+ 2 proto-data-len))
         (payload (make-array (+ 2 2 ext-data-len) :element-type '(unsigned-byte 8)))
         (pos 0))
    (setf (aref payload pos) #x00) (incf pos)
    (setf (aref payload pos) #x10) (incf pos)
    (setf (aref payload pos) (logand (ash ext-data-len -8) #xFF)) (incf pos)
    (setf (aref payload pos) (logand ext-data-len #xFF)) (incf pos)
    (setf (aref payload pos) (logand (ash proto-data-len -8) #xFF)) (incf pos)
    (setf (aref payload pos) (logand proto-data-len #xFF)) (incf pos)
    (dolist (proto protocols)
      (let ((proto-bytes (flexi-streams:string-to-octets proto :external-format :utf-8)))
        (setf (aref payload pos) (length proto-bytes)) (incf pos)
        (replace payload proto-bytes :start1 pos)
        (incf pos (length proto-bytes))))
    payload))

(defun decode-alpn (payload)
  "Decode ALPN extension. Returns list of protocol strings."
  (let ((pos 0))
    ;; Skip extension type (2 bytes)
    (incf pos 2)
    ;; Skip extension length (2 bytes)
    (incf pos 2)
    ;; Protocol list length
    (let ((list-len (logior (ash (aref payload pos) 8)
                           (aref payload (+ pos 1)))))
      (incf pos 2)
      (let ((end (+ pos list-len))
            (protocols nil))
        (loop while (< pos end)
              do (let ((proto-len (aref payload pos)))
                   (incf pos)
                   (let ((proto (flexi-streams:octets-to-string
                                 (subseq payload pos (+ pos proto-len))
                                 :external-format :utf-8)))
                     (push proto protocols))
                   (incf pos proto-len)))
        (nreverse protocols)))))

;;; Message decoding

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

(defun decode-server-hello (payload)
  "Decode ServerHello payload."
  (let ((pos 0))
    ;; Version
    (incf pos 2)
    ;; Server random
    (let ((server-random (make-array 32 :element-type '(unsigned-byte 8))))
      (replace server-random payload :start1 0 :start2 pos :end2 (+ pos 32))
      (incf pos 32)
      ;; Session ID
      (let ((session-id-len (aref payload pos)))
        (incf pos)
        (incf pos session-id-len)
        ;; Cipher suite
        (let ((cipher-suite (logior (ash (aref payload pos) 8)
                                    (aref payload (1+ pos)))))
          (incf pos 2)
          ;; Compression
          (let ((compression (aref payload pos)))
            (incf pos)
            ;; Extensions
            (let ((alpn nil))
              (when (< pos (length payload))
                (let ((ext-total-len (logior (ash (aref payload pos) 8)
                                             (aref payload (1+ pos)))))
                  (incf pos 2)
                  (let ((ext-end (+ pos ext-total-len)))
                    (loop while (< pos ext-end)
                          do (let ((ext-type (logior (ash (aref payload pos) 8)
                                                     (aref payload (1+ pos))))
                                   (ext-len (logior (ash (aref payload (+ pos 2)) 8)
                                                    (aref payload (+ pos 3)))))
                               (incf pos 4)
                               (if (= ext-type #x0010)
                                   (let ((list-len (logior (ash (aref payload pos) 8)
                                                           (aref payload (1+ pos)))))
                                     (incf pos 2)
                                     (let ((list-end (+ pos list-len)))
                                       (when (< pos list-end)
                                         (let ((proto-len (aref payload pos)))
                                           (incf pos)
                                           (setf alpn
                                                 (flexi-streams:octets-to-string
                                                  (subseq payload pos (+ pos proto-len))
                                                  :external-format :utf-8))
                                           (incf pos proto-len)))))
                                   (incf pos ext-len))))))
              (list :server-random server-random
                    :cipher-suite cipher-suite
                    :compression compression
                    :alpn alpn)))))))))

(defun decode-client-hello (payload)
  "Decode ClientHello payload. Returns plist with :version, :client-random, :cipher-suites, :alpn."
  (let ((pos 0))
    ;; Version
    (let ((major (aref payload pos))
          (minor (aref payload (1+ pos))))
      (incf pos 2)
      ;; Client random
      (let ((client-random (make-array 32 :element-type '(unsigned-byte 8))))
        (replace client-random payload :start1 0 :start2 pos :end2 (+ pos 32))
        (incf pos 32)
        ;; Session ID
        (let ((session-id-len (aref payload pos)))
          (incf pos)
          (incf pos session-id-len)
          ;; Cipher suites
          (let ((cipher-suites-len (logior (ash (aref payload pos) 8)
                                           (aref payload (1+ pos)))))
            (incf pos 2)
            (let ((cipher-suites (make-array cipher-suites-len
                                              :element-type '(unsigned-byte 8))))
              (replace cipher-suites payload :start1 0 :start2 pos :end2 (+ pos cipher-suites-len))
              (incf pos cipher-suites-len)
              ;; Compression methods
              (let ((comp-len (aref payload pos)))
                (incf pos)
                (incf pos comp-len)
                ;; Extensions (optional)
                (let ((extensions nil)
                      (alpn nil))
                  (when (< pos (length payload))
                    (let ((ext-total-len (logior (ash (aref payload pos) 8)
                                                 (aref payload (1+ pos)))))
                      (incf pos 2)
                      (let ((ext-end (+ pos ext-total-len)))
                        (loop while (< pos ext-end)
                              do (let ((ext-type (logior (ash (aref payload pos) 8)
                                                         (aref payload (1+ pos))))
                                       (ext-len (logior (ash (aref payload (+ pos 2)) 8)
                                                        (aref payload (+ pos 3)))))
                                   (incf pos 4)
                                   ;; ALPN extension (#x0010)
                                   (when (= ext-type #x0010)
                                     (setf alpn (decode-alpn-extension payload pos ext-len)))
                                   (incf pos ext-len)
                                   (push (list ext-type ext-len) extensions)))))
                  (list :version (logior (ash major 8) minor)
                        :client-random client-random
                        :cipher-suites cipher-suites
                        :extensions (nreverse extensions)
                         :alpn alpn)))))))))))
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

(defun encode-server-hello-extensions (alpn-protocol)
  "Encode ServerHello extensions. Returns raw extension TLVs without length prefix."
  (let ((extensions nil)
        (total-len 0))
    (when alpn-protocol
      (let ((alpn-ext (encode-alpn-extension-for-server-hello alpn-protocol)))
        (push alpn-ext extensions)
        (incf total-len (length alpn-ext))))
    (when extensions
      (let ((result (make-array total-len :element-type '(unsigned-byte 8)))
            (pos 0))
        (dolist (ext extensions)
          (replace result ext :start1 pos)
          (incf pos (length ext)))
        result))))

(defun encode-alpn-extension-for-server-hello (protocol)
  "Encode ALPN extension for ServerHello (with selected protocol)."
  (let ((proto-bytes (flexi-streams:string-to-octets protocol :external-format :utf-8)))
    (let* ((proto-data-len (+ 1 (length proto-bytes)))
           (ext-len (+ 2 proto-data-len))
           (payload (make-array (+ 2 2 ext-len) :element-type '(unsigned-byte 8)))
           (pos 0))
      (setf (aref payload pos) #x00) (incf pos)
      (setf (aref payload pos) #x10) (incf pos)
      (setf (aref payload pos) (logand (ash ext-len -8) #xFF)) (incf pos)
      (setf (aref payload pos) (logand ext-len #xFF)) (incf pos)
      (setf (aref payload pos) (logand (ash proto-data-len -8) #xFF)) (incf pos)
      (setf (aref payload pos) (logand proto-data-len #xFF)) (incf pos)
      (setf (aref payload pos) (length proto-bytes)) (incf pos)
      (replace payload proto-bytes :start1 pos)
      payload)))
