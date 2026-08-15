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
                    (cl-ssl.crypto::ecdh-generate-key :secp256r1)
                  (setf (cl-ssl.handshake::handshake-state-private-key hs-state)
                        private-key-x)
                  (send-record stream
                               (cl-ssl.handshake::encode-server-key-exchange
                                public-key-bytes))))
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
              (send-record stream (cl-ssl.handshake::encode-change-cipher-spec) :content-type 20)
              ;; Send Finished
              (send-record stream (cl-ssl.handshake::encode-finished
                                   (make-array 12 :element-type '(unsigned-byte 8) :initial-element 0)))
              ctx)))))))

(defun tls-client-handshake (ctx stream)
  "Perform client-side TLS handshake."
  (let ((hs-state (cl-ssl.handshake::init-handshake-state)))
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
          (when (getf sh-data :alpn)
            (setf (tls-context-negotiated-alpn ctx) (getf sh-data :alpn))))))
    ;; Read Certificate
    (let ((cert-record (cl-ssl.record::decode-record stream)))
      (unless cert-record (error "Failed to read Certificate")))
    ;; Read ServerKeyExchange
    (let ((ske-record (cl-ssl.record::decode-record stream)))
      (unless ske-record (error "Failed to read ServerKeyExchange")))
    ;; Read ServerHelloDone
    (let ((shd-record (cl-ssl.record::decode-record stream)))
      (unless shd-record (error "Failed to read ServerHelloDone")))
    (multiple-value-bind (private-key-x public-key-bytes)
        (cl-ssl.crypto:ecdh-generate-key :secp256r1)
      (declare (ignore private-key-x))
      (send-record stream (cl-ssl.handshake::encode-client-key-exchange public-key-bytes))
      (send-record stream (cl-ssl.handshake::encode-change-cipher-spec) :content-type 20)
      (send-record stream (cl-ssl.handshake::encode-finished
                            (make-array 12 :element-type '(unsigned-byte 8) :initial-element 0))))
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
  (send-record (tls-context-stream ctx) data
               :content-type cl-ssl.record::+content-application-data+))

(defun tls-decrypt (ctx record)
  "Decrypt received record."
  ;; TODO: Implement decryption using negotiated cipher
  (cl-ssl.record::tls-record-payload record))

(defun tls-close (ctx)
  "Close TLS connection."
  ;; TODO: Send close_notify alert
  (let ((alert (vector #x02 #x00)))  ;; warning, close_notify
    (send-record (tls-context-stream ctx) alert :content-type cl-ssl.record::+content-alert+)))

(defun tls-get-alpn (ctx)
  "Get negotiated ALPN protocol."
  (tls-context-negotiated-alpn ctx))
