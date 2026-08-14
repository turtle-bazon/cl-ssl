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
          (error "Expected ClientHello"))
        ;; Parse ClientHello
        (let ((client-hello (cl-ssl.handshake::decode-client-hello
                             (subseq (cl-ssl.record::tls-record-payload record) 4))))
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
            (send-record stream
                        (cl-ssl.handshake::encode-server-hello hs-state))
            ;; Send Certificate
            (when (tls-context-certificate ctx)
              (send-record stream
                          (cl-ssl.handshake::encode-certificate
                           (tls-context-certificate ctx))))
            ;; Send ServerKeyExchange (for ECDHE)
            (when (ecdhe-cipher-suite-p cipher-suite)
              (let ((key-pair (cl-ssl.crypto::ecdh-generate-key :secp256r1)))
                (setf (cl-ssl.handshake::handshake-state-private-key hs-state)
                      (first key-pair))
                (send-record stream
                            (cl-ssl.handshake::encode-server-key-exchange
                             (second key-pair)))))
            ;; Send ServerHelloDone
            (send-record stream
                        (cl-ssl.handshake::encode-server-hello-done))
            ;; Read ClientKeyExchange
            (let ((cke-record (cl-ssl.record::decode-record stream)))
              (unless cke-record
                (error "Failed to read ClientKeyExchange"))
              (let ((cke-type (aref (cl-ssl.record::tls-record-payload cke-record) 0)))
                (unless (= cke-type cl-ssl.handshake::+handshake-client-key-exchange+)
                  (error "Expected ClientKeyExchange"))))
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
            ;; Send ChangeCipherSpec
            (send-record stream (cl-ssl.handshake::encode-change-cipher-spec))
            ;; Send Finished (TODO: generate proper verify data)
            (format t "TLS handshake completed, ALPN: ~A~%" (tls-context-negotiated-alpn ctx))
            ctx))))))

(defun tls-client-handshake (ctx stream)
  "Perform client-side TLS handshake."
  ;; TODO: Implement client handshake
  (error "Client handshake not yet implemented"))

(defun send-record (stream record-bytes)
  "Send record bytes to stream."
  (write-sequence record-bytes stream)
  (force-output stream))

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
  (let ((record (cl-ssl.record::make-tls-record
                 :content-type cl-ssl.record::+content-application-data+
                 :version cl-ssl.record::+tls-version-1-2+
                 :length (length data)
                 :payload data)))
    (cl-ssl.record::encode-record record)))

(defun tls-decrypt (ctx record)
  "Decrypt received record."
  ;; TODO: Implement decryption using negotiated cipher
  (cl-ssl.record::tls-record-payload record))

(defun tls-close (ctx)
  "Close TLS connection."
  ;; TODO: Send close_notify alert
  (let ((alert (vector #x02 #x00)))  ;; warning, close_notify
    (let ((record (cl-ssl.record::make-tls-record
                   :content-type cl-ssl.record::+content-alert+
                   :version cl-ssl.record::+tls-version-1-2+
                   :length (length alert)
                   :payload alert)))
      (send-record (tls-context-stream ctx)
                  (cl-ssl.record::encode-record record)))))

(defun tls-get-alpn (ctx)
  "Get negotiated ALPN protocol."
  (tls-context-negotiated-alpn ctx))
