(in-package #:cl-ssl)

;;; TLS protocol implementation

(defconstant +tls-max-record-size+ 16384)

(defun tls-handshake (ctx stream &optional (role :server))
  "Perform TLS handshake. Returns context on success, NIL on failure."
  (handler-case
      (progn
        (setf (tls-context-stream ctx) stream)
        (setf (tls-context-handshake-state ctx)
              (cl-ssl.handshake::init-handshake-state))
        (case role
          (:server (tls-server-handshake ctx stream))
          (:client (tls-client-handshake ctx stream))))
    (error (e)
      (format t "TLS handshake error: ~A~%" e)
      nil)))

(defun tls-server-handshake (ctx stream)
  "Perform server-side TLS handshake."
  (let ((hs-state (tls-context-handshake-state ctx)))
    ;; Read ClientHello
    (let ((record (cl-ssl.record::decode-record stream)))
      (unless record
        (error "Failed to read ClientHello"))
      (unless (= (cl-ssl.record::tls-record-content-type record)
                 cl-ssl.record::+content-handshake+)
        (error "Expected handshake record"))
      (let ((msg-type (aref (cl-ssl.record::tls-record-payload record) 0)))
        (unless (= msg-type cl-ssl.handshake::+handshake-client-hello+)
          (error "Expected ClientHello, got ~A" msg-type))
        ;; Parse ClientHello
        (let* ((payload (cl-ssl.record::tls-record-payload record))
               (ch-payload (subseq payload 4)))
          (let ((client-hello (handler-case
                                  (cl-ssl.handshake::decode-client-hello ch-payload)
                                (error (e)
                                  (error "ClientHello decode failed: ~A" e)))))
            ;; Store client random
            (setf (cl-ssl.handshake::handshake-state-client-random hs-state)
                  (getf client-hello :client-random))
            ;; Select cipher suite
            (let ((cipher-suite (select-cipher-suite
                                 (getf client-hello :cipher-suites)
                                 (tls-context-cipher-suites ctx))))
              (unless cipher-suite
                (error "No common cipher suite"))
              (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state) cipher-suite)
              ;; Negotiate ALPN
              (let ((alpn (cl-ssl.handshake::negotiate-alpn
                           (getf client-hello :alpn)
                           (tls-context-alpn-protocols ctx))))
                (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state) alpn)
                (setf (tls-context-negotiated-alpn ctx) alpn))
              ;; Generate server random
              (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
                    (cl-ssl.crypto:generate-random-bytes 32))
              ;; Send ServerHello
              (let ((sh-bytes (cl-ssl.handshake::encode-server-hello hs-state)))
                (send-record stream sh-bytes))
              ;; Send Certificate
              (when (tls-context-certificate ctx)
                (send-record stream
                             (cl-ssl.handshake::encode-certificate
                              (tls-context-certificate ctx))))
              ;; Send ServerKeyExchange (for ECDHE)
              (when (ecdhe-cipher-suite-p cipher-suite)
                (multiple-value-bind (private-key-x public-key-bytes)
                    (cl-ssl.crypto:ecdh-generate-key :secp256r1)
                  (setf (cl-ssl.handshake::handshake-state-private-key hs-state)
                        private-key-x)
                  (send-record stream
                               (cl-ssl.handshake::encode-server-key-exchange
                                public-key-bytes))))
              ;; Send ServerHelloDone
              (send-record stream
                           (cl-ssl.handshake::encode-server-hello-done))
              ;; Read ClientKeyExchange
              (let* ((cke-record (cl-ssl.record::decode-record stream))
                     (cke-payload (cl-ssl.record::tls-record-payload cke-record))
                     (client-public-key
                       (when (and cke-payload
                                  (= (aref cke-payload 0) cl-ssl.handshake::+handshake-client-key-exchange+))
                         (let* ((cke-body (subseq cke-payload 4))
                                (pk-len (aref cke-body 0))
                                (pub-key (make-array pk-len :element-type '(unsigned-byte 8))))
                           (replace pub-key cke-body :start1 0 :start2 1)
                           pub-key))))
                (unless client-public-key
                  (error "Expected ClientKeyExchange"))
                ;; Read ChangeCipherSpec
                (let ((ccs-record (cl-ssl.record::decode-record stream)))
                  (unless ccs-record
                    (error "Failed to read ChangeCipherSpec"))
                  (unless (= (cl-ssl.record::tls-record-content-type ccs-record)
                             cl-ssl.record::+content-change-cipher-spec+)
                    (error "Expected ChangeCipherSpec")))
                ;; Read Finished
                (let ((fin-record (cl-ssl.record::decode-record stream)))
                  (unless fin-record
                    (error "Failed to read Finished")))
                ;; Derive keys
                (let ((pre-master-secret (cl-ssl.crypto:ecdh-agree
                                          (cl-ssl.handshake::handshake-state-private-key hs-state)
                                          client-public-key
                                          :secp256r1)))
                (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                      pre-master-secret)
                (let ((master-secret (cl-ssl.crypto:compute-master-secret
                                      pre-master-secret
                                      (cl-ssl.handshake::handshake-state-client-random hs-state)
                                      (cl-ssl.handshake::handshake-state-server-random hs-state))))
                  (setf (cl-ssl.handshake::handshake-state-master-secret hs-state)
                        master-secret)
                  (multiple-value-bind (write-state read-state)
                      (cl-ssl.crypto:derive-cipher-states
                       cipher-suite master-secret
                       (cl-ssl.handshake::handshake-state-client-random hs-state)
                       (cl-ssl.handshake::handshake-state-server-random hs-state))
                    (setf (tls-context-write-state ctx) write-state)
                     (setf (tls-context-read-state ctx) read-state)))))
              ;; Send ChangeCipherSpec
              (send-record stream (cl-ssl.handshake::encode-change-cipher-spec) :content-type 20)
              ;; Send Finished
              (let ((verify-data (cl-ssl.crypto:compute-verify-data
                                  (cl-ssl.handshake::handshake-state-master-secret hs-state)
                                  "server finished"
                                  (cl-ssl.handshake::handshake-state-handshake-messages hs-state))))
                (send-record stream (cl-ssl.handshake::encode-finished verify-data)))
              ctx)))))))

(defun tls-client-handshake (ctx stream)
  "Perform client-side TLS handshake."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (setf (cl-ssl.handshake::handshake-state-client-random hs-state)
          (cl-ssl.crypto:generate-random-bytes 32))
    (when (tls-context-alpn-protocols ctx)
      (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state)
            (first (tls-context-alpn-protocols ctx))))
    (send-record stream (cl-ssl.handshake::encode-client-hello hs-state))
    ;; Read ServerHello
    (let ((sh-record (cl-ssl.record::decode-record stream)))
      (unless sh-record (error "Failed to read ServerHello"))
      (let ((sh-payload (cl-ssl.record::tls-record-payload sh-record)))
        (unless (= (aref sh-payload 0) cl-ssl.handshake::+handshake-server-hello+)
          (error "Expected ServerHello"))
        (let ((sh-data (cl-ssl.handshake::decode-server-hello (subseq sh-payload 4))))
          (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                (getf sh-data :cipher-suite))
          (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
                (getf sh-data :server-random))
          (when (getf sh-data :alpn)
            (setf (tls-context-negotiated-alpn ctx) (getf sh-data :alpn))))))
    ;; Read Certificate
    (let ((cert-record (cl-ssl.record::decode-record stream)))
      (unless cert-record (error "Failed to read Certificate")))
    ;; Read ServerKeyExchange
    (let ((ske-record (cl-ssl.record::decode-record stream)))
      (unless ske-record (error "Failed to read ServerKeyExchange"))
      (let ((ske-payload (cl-ssl.record::tls-record-payload ske-record)))
        (when (and ske-payload
                   (= (aref ske-payload 0) cl-ssl.handshake::+handshake-server-key-exchange+))
          ;; Store server's ECDHE public key (skip 4-byte handshake header)
          (let ((server-pub-key (subseq ske-payload 4)))
            (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                  server-pub-key)))))
    ;; Read ServerHelloDone
    (let ((shd-record (cl-ssl.record::decode-record stream)))
      (unless shd-record (error "Failed to read ServerHelloDone")))
    (multiple-value-bind (private-key-x public-key-bytes)
        (cl-ssl.crypto:ecdh-generate-key :secp256r1)
      (setf (cl-ssl.handshake::handshake-state-private-key hs-state)
            private-key-x)
      ;; Derive pre-master secret
      (let ((pre-master-secret (cl-ssl.crypto:ecdh-agree
                                private-key-x
                                (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                                :secp256r1)))
        ;; Compute master secret
        (let ((master-secret (cl-ssl.crypto:compute-master-secret
                              pre-master-secret
                              (cl-ssl.handshake::handshake-state-client-random hs-state)
                              (cl-ssl.handshake::handshake-state-server-random hs-state))))
          (setf (cl-ssl.handshake::handshake-state-master-secret hs-state)
                master-secret)
          ;; Derive cipher states
          (multiple-value-bind (write-state read-state)
              (cl-ssl.crypto:derive-cipher-states
               (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
               master-secret
               (cl-ssl.handshake::handshake-state-client-random hs-state)
               (cl-ssl.handshake::handshake-state-server-random hs-state))
            (setf (tls-context-write-state ctx) write-state)
            (setf (tls-context-read-state ctx) read-state))
          (send-record stream (cl-ssl.handshake::encode-client-key-exchange public-key-bytes))
          (send-record stream (cl-ssl.handshake::encode-change-cipher-spec) :content-type 20)
          (let ((verify-data (cl-ssl.crypto:compute-verify-data
                              master-secret
                              "client finished"
                              (cl-ssl.handshake::handshake-state-handshake-messages hs-state))))
            (send-record stream (cl-ssl.handshake::encode-finished verify-data))))))
    (let ((ccs-record (cl-ssl.record::decode-record stream)))
      (unless ccs-record (error "Failed to read server ChangeCipherSpec")))
    (let ((fin-record (cl-ssl.record::decode-record stream)))
      (unless fin-record (error "Failed to read server Finished")))
    ctx))

(defun send-record (stream data &key (content-type 22))
  "Wrap DATA in TLS record and send to stream. CONTENT-TYPE defaults to handshake (22)."
  (let ((record-bytes (cl-ssl.record::encode-record
                       (cl-ssl.record::make-tls-record
                        :content-type content-type
                        :version +tls-version-1-2+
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

(defun tls-encrypt (ctx data)
  "Encrypt data for sending."
  (let ((write-state (tls-context-write-state ctx)))
    (if write-state
        (let ((encrypted (cl-ssl.crypto:record-encrypt
                           (cl-ssl.handshake::handshake-state-cipher-suite
                            (tls-context-handshake-state ctx))
                           write-state
                           cl-ssl.record::+content-application-data+
                           data)))
          (send-record (tls-context-stream ctx) encrypted
                       :content-type cl-ssl.record::+content-application-data+))
        ;; No cipher state yet, send plaintext
        (send-record (tls-context-stream ctx) data
                     :content-type cl-ssl.record::+content-application-data+))))

(defun tls-decrypt (ctx record)
  "Decrypt received record."
  (let ((read-state (tls-context-read-state ctx)))
    (if read-state
        (cl-ssl.crypto:record-decrypt
         (cl-ssl.handshake::handshake-state-cipher-suite
          (tls-context-handshake-state ctx))
         read-state
         (cl-ssl.record::tls-record-content-type record)
         (cl-ssl.record::tls-record-payload record))
        ;; No cipher state yet, return plaintext
        (cl-ssl.record::tls-record-payload record))))

(defun tls-close (ctx)
  "Close TLS connection."
  (let ((alert (vector #x01 #x00)))  ;; warning level, close_notify
    (send-record (tls-context-stream ctx) alert :content-type cl-ssl.record::+content-alert+)))

(defun tls-get-alpn (ctx)
  "Get negotiated ALPN protocol."
  (tls-context-negotiated-alpn ctx))
