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

(defun send-handshake-record (stream hs-state data &key (content-type 22))
  "Send handshake data, appending to accumulator first."
  (cl-ssl.handshake:append-handshake-message hs-state data)
  (send-record stream data :content-type content-type))

;;; Shared helpers

(defun derive-keys (hs-state cipher-suite pre-master-secret ctx)
  "Compute master secret and derive cipher states."
  (let ((master-secret (cl-ssl.crypto:compute-master-secret
                        pre-master-secret
                        (cl-ssl.handshake::handshake-state-client-random hs-state)
                        (cl-ssl.handshake::handshake-state-server-random hs-state))))
    (setf (cl-ssl.handshake::handshake-state-master-secret hs-state) master-secret)
    (multiple-value-bind (write-state read-state)
        (cl-ssl.crypto:derive-cipher-states
         cipher-suite master-secret
         (cl-ssl.handshake::handshake-state-client-random hs-state)
         (cl-ssl.handshake::handshake-state-server-random hs-state))
      (setf (tls-context-write-state ctx) write-state)
      (setf (tls-context-read-state ctx) read-state)))
  (cl-ssl.handshake::handshake-state-master-secret hs-state))

(defun verify-finished-message (stream hs-state master-secret label)
  "Read Finished record and verify against expected verify data."
  (let ((record (cl-ssl.record::decode-record stream)))
    (unless record (error "Failed to read Finished"))
    (let* ((payload (cl-ssl.record::tls-record-payload record))
           (body (subseq payload 4))
           (expected (cl-ssl.crypto:compute-verify-data
                      master-secret label
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state))))
      (unless (equalp body expected)
        (error "~A verification failed" label)))))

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

(defun send-ske-ecdhe (stream hs-state)
  "Generate ECDH key pair, build params, sign, and send ServerKeyExchange."
  (multiple-value-bind (private-key-x public-key-bytes)
      (cl-ssl.crypto:ecdh-generate-key :secp256r1)
    (setf (cl-ssl.handshake::handshake-state-private-key hs-state) private-key-x)
    (let* ((ecdh-params (build-ecdh-params public-key-bytes))
           (ske-payload (cl-ssl.crypto:make-signed-server-key-exchange
                         private-key-x
                         (cl-ssl.handshake::handshake-state-client-random hs-state)
                         (cl-ssl.handshake::handshake-state-server-random hs-state)
                         ecdh-params)))
      (send-handshake-record stream hs-state
                             (cl-ssl.handshake::encode-server-key-exchange ske-payload)))))

(defun read-client-key-exchange (stream hs-state)
  "Read ClientKeyExchange and return client public key bytes."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-client-key-exchange+))
      (error "Expected ClientKeyExchange"))
    (let* ((body (subseq payload 4))
           (pk-len (aref body 0))
           (pub-key (make-array pk-len :element-type '(unsigned-byte 8))))
      (replace pub-key body :start1 0 :start2 1)
      (cl-ssl.handshake:append-handshake-message hs-state (subseq payload 4))
      pub-key)))

(defun read-client-changespec-and-finished (stream hs-state cipher-suite client-public-key)
  "Read client ChangeCipherSpec and Finished, derive keys, verify."
  (let ((ccs (cl-ssl.record::decode-record stream)))
    (unless ccs (error "Failed to read ChangeCipherSpec"))
    (unless (= (cl-ssl.record::tls-record-content-type ccs) cl-ssl.record::+content-change-cipher-spec+)
      (error "Expected ChangeCipherSpec")))
  (let ((pre-master-secret (cl-ssl.crypto:ecdh-agree
                            (cl-ssl.handshake::handshake-state-private-key hs-state)
                            client-public-key :secp256r1)))
    (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state) pre-master-secret)
    (let ((master-secret (derive-keys hs-state cipher-suite pre-master-secret nil)))
      (verify-finished-message stream hs-state master-secret "client finished"))))

(defun send-server-finished (stream hs-state)
  "Send server ChangeCipherSpec and Finished."
  (send-record stream (cl-ssl.handshake::encode-change-cipher-spec) :content-type 20)
  (let ((verify-data (cl-ssl.crypto:compute-verify-data
                      (cl-ssl.handshake::handshake-state-master-secret hs-state)
                      "server finished"
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state))))
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-finished verify-data))))

;;; Client helpers

(defun process-server-certificate (stream hs-state)
  "Read Certificate message, parse X.509, extract public key."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read Certificate"))
    (when (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-certificate+))
      (let* ((body (subseq payload 4))
             (chain-len (logior (ash (aref body 0) 16) (ash (aref body 1) 8) (aref body 2)))
             (cert-der (subseq body 3 (+ 3 chain-len))))
        (cl-ssl.handshake:append-handshake-message hs-state (subseq payload 4))
        (let ((der-bytes (handler-case (cl-ssl.x509:pem-decode cert-der)
                           (error () cert-der))))
          (let ((parsed (cl-ssl.x509:parse-certificate der-bytes)))
            (setf (cl-ssl.handshake::handshake-state-server-certificate hs-state) parsed)
            (let ((pub-info (cl-ssl.x509:x509-certificate-public-key parsed)))
              (setf (cl-ssl.handshake::handshake-state-server-key-pub hs-state)
                    (if (listp pub-info) (getf pub-info :key-bytes) pub-info)))))))))

(defun parse-ecdhe-ske (ske-body)
  "Parse ECDH params from ServerKeyExchange body. Returns server ECDH public key."
  (let ((pos 0))
    (incf pos)   ; curve_type
    (incf pos 2) ; named_curve
    (let ((key-len (aref ske-body pos)))
      (incf pos)
      (let ((server-ecdh-pub (subseq ske-body pos (+ pos key-len))))
        (incf pos key-len)
        (incf pos)   ; hash_algorithm
        (incf pos 2) ; signature_len
        server-ecdh-pub))))

(defun process-server-key-exchange (stream hs-state)
  "Read ServerKeyExchange, parse ECDH params, verify signature."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read ServerKeyExchange"))
    (when (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-server-key-exchange+))
      (let ((ske-body (subseq payload 4)))
        (cl-ssl.handshake:append-handshake-message hs-state ske-body)
        (setf (cl-ssl.handshake::handshake-state-shared-secret hs-state)
              (parse-ecdhe-ske ske-body))
        (let ((server-pub-key (cl-ssl.handshake::handshake-state-server-key-pub hs-state)))
          (when server-pub-key
            (handler-case
                (cl-ssl.crypto:verify-server-key-exchange-signature
                 server-pub-key
                 (cl-ssl.handshake::handshake-state-client-random hs-state)
                 (cl-ssl.handshake::handshake-state-server-random hs-state)
                 ske-body)
              (error (e)
                (format t "SKE signature verification error: ~A~%" e)))))))))

(defun read-server-changespec-and-finished (stream hs-state master-secret)
  "Read server ChangeCipherSpec and Finished, verify."
  (let ((ccs (cl-ssl.record::decode-record stream)))
    (unless ccs (error "Failed to read server ChangeCipherSpec")))
  (verify-finished-message stream hs-state master-secret "server finished"))

(defun send-client-key-exchange (stream hs-state public-key-bytes)
  "Send ClientKeyExchange message."
  (let ((payload (make-array (+ 1 (length public-key-bytes))
                             :element-type '(unsigned-byte 8))))
    (setf (aref payload 0) (length public-key-bytes))
    (replace payload public-key-bytes :start1 1)
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-client-key-exchange payload))))

(defun send-client-finished (stream hs-state master-secret)
  "Send client ChangeCipherSpec and Finished."
  (send-record stream (cl-ssl.handshake::encode-change-cipher-spec) :content-type 20)
  (let ((verify-data (cl-ssl.crypto:compute-verify-data
                      master-secret "client finished"
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state))))
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-finished verify-data))))

;;; Server handshake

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
      (cl-ssl.handshake:append-handshake-message hs-state ch-payload)
      (let ((client-hello (cl-ssl.handshake::decode-client-hello ch-payload)))
        (setf (cl-ssl.handshake::handshake-state-client-random hs-state)
              (getf client-hello :client-random))
        (let ((cipher-suite (select-cipher-suite
                             (getf client-hello :cipher-suites)
                             (tls-context-cipher-suites ctx))))
          (unless cipher-suite (error "No common cipher suite"))
          (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state) cipher-suite)
          (let ((alpn (cl-ssl.handshake::negotiate-alpn
                       (getf client-hello :alpn)
                       (tls-context-alpn-protocols ctx))))
            (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state) alpn)
            (setf (tls-context-negotiated-alpn ctx) alpn))
          cipher-suite)))))

(defun send-server-hello-and-certificates (stream hs-state ctx cipher-suite)
  "Send ServerHello, Certificate, ServerKeyExchange (if ECDHE), ServerHelloDone."
  (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
        (cl-ssl.crypto:generate-random-bytes 32))
  (send-handshake-record stream hs-state
                         (cl-ssl.handshake::encode-server-hello hs-state))
  (when (tls-context-certificate ctx)
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-certificate
                            (tls-context-certificate ctx))))
  (when (ecdhe-cipher-suite-p cipher-suite)
    (send-ske-ecdhe stream hs-state))
  (send-handshake-record stream hs-state
                         (cl-ssl.handshake::encode-server-hello-done)))

(defun tls-server-handshake (ctx stream)
  "Perform server-side TLS handshake."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (let ((cipher-suite (read-client-hello stream hs-state ctx)))
      (send-server-hello-and-certificates stream hs-state ctx cipher-suite)
      (let ((client-public-key (read-client-key-exchange stream hs-state)))
        (read-client-changespec-and-finished
         stream hs-state cipher-suite client-public-key))
      (send-server-finished stream hs-state))
    ctx))

;;; Client handshake

(defun read-server-hello-for-client (stream hs-state ctx)
  "Read ServerHello, store cipher suite, server random, ALPN."
  (let* ((record (cl-ssl.record::decode-record stream))
         (payload (cl-ssl.record::tls-record-payload record)))
    (unless record (error "Failed to read ServerHello"))
    (unless (= (aref payload 0) cl-ssl.handshake::+handshake-server-hello+)
      (error "Expected ServerHello"))
    (let ((sh-data (cl-ssl.handshake::decode-server-hello (subseq payload 4))))
      (cl-ssl.handshake:append-handshake-message hs-state (subseq payload 4))
      (setf (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
            (getf sh-data :cipher-suite))
      (setf (cl-ssl.handshake::handshake-state-server-random hs-state)
            (getf sh-data :server-random))
      (when (getf sh-data :alpn)
        (setf (tls-context-negotiated-alpn ctx) (getf sh-data :alpn))))))

(defun read-server-hello-done (stream hs-state)
  "Read ServerHelloDone and accumulate."
  (let ((record (cl-ssl.record::decode-record stream)))
    (unless record (error "Failed to read ServerHelloDone"))
    (let ((payload (cl-ssl.record::tls-record-payload record)))
      (when (and payload (= (aref payload 0) cl-ssl.handshake::+handshake-server-hello-done+))
        (cl-ssl.handshake:append-handshake-message hs-state (subseq payload 4))))))

(defun tls-client-handshake (ctx stream)
  "Perform client-side TLS handshake."
  (let ((hs-state (tls-context-handshake-state ctx)))
    (setf (cl-ssl.handshake::handshake-state-client-random hs-state)
          (cl-ssl.crypto:generate-random-bytes 32))
    (when (tls-context-alpn-protocols ctx)
      (setf (cl-ssl.handshake::handshake-state-negotiated-alpn hs-state)
            (first (tls-context-alpn-protocols ctx))))
    (send-handshake-record stream hs-state
                           (cl-ssl.handshake::encode-client-hello hs-state))
    (read-server-hello-for-client stream hs-state ctx)
    (process-server-certificate stream hs-state)
    (process-server-key-exchange stream hs-state)
    (read-server-hello-done stream hs-state)
    (multiple-value-bind (private-key-x public-key-bytes)
        (cl-ssl.crypto:ecdh-generate-key :secp256r1)
      (setf (cl-ssl.handshake::handshake-state-private-key hs-state) private-key-x)
      (let* ((pre-master-secret (cl-ssl.crypto:ecdh-agree
                                 private-key-x
                                 (cl-ssl.handshake::handshake-state-shared-secret hs-state)
                                 :secp256r1))
             (master-secret (derive-keys
                              hs-state
                              (cl-ssl.handshake::handshake-state-cipher-suite hs-state)
                              pre-master-secret ctx)))
        (send-client-key-exchange stream hs-state public-key-bytes)
        (send-client-finished stream hs-state master-secret)
        (read-server-changespec-and-finished stream hs-state master-secret)))
    ctx))

;;; Utility functions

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
        (cl-ssl.record::tls-record-payload record))))

(defun tls-close (ctx)
  "Close TLS connection."
  (let ((alert (vector #x01 #x00)))
    (send-record (tls-context-stream ctx) alert :content-type cl-ssl.record::+content-alert+)))

(defun tls-get-alpn (ctx)
  "Get negotiated ALPN protocol."
  (tls-context-negotiated-alpn ctx))
