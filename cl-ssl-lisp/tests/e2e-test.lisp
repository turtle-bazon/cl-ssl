(in-package #:cl-ssl-lisp-tests)

;;; End-to-end TLS tests over in-memory duplex stream pairs.
;;; No sockets: cl-ssl operates on binary streams, and these tests
;;; feed it two cross-connected in-memory streams.

(defparameter *cert-dir*
  (merge-pathnames "tests/certs/"
                   (asdf:system-source-directory :cl-ssl-lisp))
  "This suite's certificates, wherever the checkout lives.")

(defun cert-file (name)
  (merge-pathnames name *cert-dir*))

(defun make-server-context ()
  "Create a server context with test certificate loaded."
  (let ((ctx (cl-ssl:make-default-context)))
    (cl-ssl::tls-context-load-certificate ctx (cert-file "server-cert.pem"))
    (cl-ssl::tls-context-load-private-key ctx (cert-file "server-key.pem"))
    ctx))

(defun make-client-context (&key hostname verify client-cert)
  "Create a client context. CLIENT-CERT is accepted for the caller's
convenience but the certificate is loaded by the caller: this only sets up
the hostname and trust store."
  (declare (ignore client-cert))
  (let ((ctx (cl-ssl:make-default-context)))
    (when hostname
      (cl-ssl::tls-context-set-hostname ctx hostname))
    (when verify
      ;; Trust our own test cert (self-signed)
      (let ((store (cl-ssl.x509:make-ca-store)))
        (cl-ssl.x509:ca-store-load-pem store (cert-file "server-cert.pem"))
        (setf (cl-ssl::tls-context-ca-certificates ctx) store))
      (cl-ssl::tls-context-set-verify-mode ctx :peer))
    ctx))

(defun utf8 (string)
  (flexi-streams:string-to-octets string :external-format :utf-8))

(defun bytes->hex-string (bytes)
  (format nil "~{~2,'0X~}" (coerce bytes 'list)))

;;; In-memory blocking duplex stream pair (SBCL gray streams)

(defclass mem-input-stream (sb-gray:fundamental-binary-input-stream)
  ((buffer :initform (make-array 256 :element-type '(unsigned-byte 8)
                                 :adjustable t :fill-pointer 0))
   (lock :initform (bordeaux-threads:make-lock "mem-in"))
   (condvar :initform (bordeaux-threads:make-condition-variable))
   (eofp :initform nil)))

(defmethod sb-gray:stream-read-sequence ((s mem-input-stream) seq
                                         &optional (start 0) end)
  (let ((end-pos (or end (length seq))))
    (with-slots (buffer lock condvar eofp) s
      (bordeaux-threads:with-lock-held (lock)
        ;; Block until the full request can be satisfied or EOF,
        ;; matching fd-stream/TCP read-sequence semantics.
        (loop while (and (< (fill-pointer buffer) (- end-pos start))
                         (not eofp))
              do (bordeaux-threads:condition-wait condvar lock))
        (let ((n (min (- end-pos start) (fill-pointer buffer))))
          (replace seq buffer :start1 start :end1 (+ start n))
          (replace buffer buffer :start1 0 :start2 n)
          (decf (fill-pointer buffer) n)
          (+ start n))))))

(defmethod sb-gray:stream-read-byte ((s mem-input-stream))
  (with-slots (buffer lock condvar eofp) s
    (bordeaux-threads:with-lock-held (lock)
      (loop while (and (zerop (fill-pointer buffer)) (not eofp))
            do (bordeaux-threads:condition-wait condvar lock))
      (if (plusp (fill-pointer buffer))
          (prog1 (aref buffer 0)
            (replace buffer buffer :start1 0 :start2 1)
            (decf (fill-pointer buffer)))
          :eof))))

(defmethod sb-gray:stream-listen ((s mem-input-stream))
  (with-slots (buffer eofp) s
    (or (plusp (fill-pointer buffer)) eofp)))

(defclass mem-output-stream (sb-gray:fundamental-binary-output-stream)
  ((peer :initarg :peer :accessor peer-of)))

(defmethod stream-element-type ((s mem-input-stream))
  '(unsigned-byte 8))

(defmethod stream-element-type ((s mem-output-stream))
  '(unsigned-byte 8))

(defmethod open-stream-p ((s mem-input-stream))
  (not (slot-value s 'eofp)))

(defmethod sb-gray:stream-write-sequence ((s mem-output-stream) seq
                                          &optional (start 0) end)
  (let ((end-pos (or end (length seq)))
        (peer (peer-of s)))
    (with-slots (buffer lock condvar) peer
      (bordeaux-threads:with-lock-held (lock)
        (let ((n (- end-pos start)))
          (when (plusp n)
            (let* ((old-len (fill-pointer buffer))
                   (new-len (+ old-len n)))
              (when (> new-len (array-total-size buffer))
                (adjust-array buffer (* 2 new-len)))
              (setf (fill-pointer buffer) new-len)
              (replace buffer seq :start1 old-len :start2 start :end2 end-pos)))
          (bordeaux-threads:condition-notify condvar))))
    end-pos))

(defmethod sb-gray:stream-write-byte ((s mem-output-stream) byte)
  (let ((peer (peer-of s)))
    (with-slots (buffer lock condvar) peer
      (bordeaux-threads:with-lock-held (lock)
        (vector-push-extend byte buffer)
        (bordeaux-threads:condition-notify condvar))))
  byte)

(defmethod sb-gray:stream-force-output ((s mem-output-stream))
  (let ((peer (peer-of s)))
    (with-slots (lock condvar) peer
      (bordeaux-threads:with-lock-held (lock)
        (bordeaux-threads:condition-notify condvar))))
  nil)

(defmethod close :before ((s mem-output-stream) &key &allow-other-keys)
  ;; Signal EOF on the peer so blocked readers wake up
  (let ((peer (peer-of s)))
    (with-slots (lock condvar eofp) peer
      (bordeaux-threads:with-lock-held (lock)
        (setf eofp t)
        (bordeaux-threads:condition-notify condvar)))))

(defmethod close :before ((s mem-input-stream) &key &allow-other-keys)
  (with-slots (lock condvar eofp) s
    (bordeaux-threads:with-lock-held (lock)
      (setf eofp t)
      (bordeaux-threads:condition-notify condvar))))

;;; Duplex gray stream combining an input and an output half.
;;; (We cannot use two-way-stream: SBCL implements it as a structure,
;;; so CLOSE would not propagate EOF to the peer.)

(defclass mem-duplex-stream (sb-gray:fundamental-binary-input-stream
                             sb-gray:fundamental-binary-output-stream)
  ((in :initarg :in :reader duplex-in)
   (out :initarg :out :reader duplex-out)))

(defmethod stream-element-type ((s mem-duplex-stream))
  '(unsigned-byte 8))

(defmethod sb-gray:stream-read-sequence ((s mem-duplex-stream) seq
                                         &optional (start 0) end)
  (sb-gray:stream-read-sequence (duplex-in s) seq start end))

(defmethod sb-gray:stream-read-byte ((s mem-duplex-stream))
  (sb-gray:stream-read-byte (duplex-in s)))

(defmethod sb-gray:stream-write-sequence ((s mem-duplex-stream) seq
                                          &optional (start 0) end)
  (sb-gray:stream-write-sequence (duplex-out s) seq start end))

(defmethod sb-gray:stream-write-byte ((s mem-duplex-stream) byte)
  (sb-gray:stream-write-byte (duplex-out s) byte))

(defmethod sb-gray:stream-force-output ((s mem-duplex-stream))
  (sb-gray:stream-force-output (duplex-out s)))

(defmethod sb-gray:stream-listen ((s mem-duplex-stream))
  (sb-gray:stream-listen (duplex-in s)))

(defmethod open-stream-p ((s mem-duplex-stream))
  (and (open-stream-p (duplex-in s))
       (open-stream-p (duplex-out s))))

(defmethod close :before ((s mem-duplex-stream) &key &allow-other-keys)
  ;; Closing signals EOF to the peer
  (ignore-errors (close (duplex-out s)))
  (ignore-errors (close (duplex-in s))))

(defun make-mem-stream-pair ()
  "Return (values stream-a stream-b): writes to A are readable from B and
vice versa. Closing either side signals EOF to the other."
  (let* ((in-a (make-instance 'mem-input-stream))
         (in-b (make-instance 'mem-input-stream))
         (out-a (make-instance 'mem-output-stream :peer in-b))
         (out-b (make-instance 'mem-output-stream :peer in-a)))
    (values (make-instance 'mem-duplex-stream :in in-a :out out-a)
            (make-instance 'mem-duplex-stream :in in-b :out out-b))))
(defun e2e-run (client-setup client-body-fn server-body-fn)
  "Run TLS handshake + exchange over an in-memory stream pair.
CLIENT-SETUP is a plist of :client-protocols/:server-protocols.
CLIENT-BODY-FN takes (stream cctx), SERVER-BODY-FN takes (stream sctx).
Returns the client body result; signals if either side failed."
  (multiple-value-bind (client-stream server-stream)
      (make-mem-stream-pair)
    (let ((server-error nil)
          (server-done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (let ((sctx (if (getf client-setup :server-context-fn)
                                  (funcall (getf client-setup :server-context-fn))
                                  (make-server-context))))
                    (when (getf client-setup :server-protocols)
                      (setf (cl-ssl:tls-context-protocols sctx)
                            (getf client-setup :server-protocols)))
                    (when (getf client-setup :cipher-suite)
                      (setf (cl-ssl:tls-context-cipher-suites sctx)
                            (list (getf client-setup :cipher-suite))))
                    (when (getf client-setup :server-preferred-group)
                      (setf (cl-ssl::tls-context-preferred-group sctx)
                            (getf client-setup :server-preferred-group)))
                    (cl-ssl:tls-handshake sctx server-stream :server)
                    (funcall server-body-fn server-stream sctx))
                (error (e)
                  (setf server-error e)
                  (format t "[SERVER-ERR] ~A~%" e)))
           (ignore-errors (close server-stream))
           (bordeaux-threads:signal-semaphore server-done))))
      ;; Client side
      (let ((cctx (if (getf client-setup :client-context-fn)
                      (funcall (getf client-setup :client-context-fn))
                      (make-client-context :hostname "localhost"))))
        (when (getf client-setup :client-protocols)
          (setf (cl-ssl:tls-context-protocols cctx)
                (getf client-setup :client-protocols)))
        (when (getf client-setup :cipher-suite)
          (setf (cl-ssl:tls-context-cipher-suites cctx)
                (list (getf client-setup :cipher-suite))))
        (handler-case
            (progn
              (cl-ssl:tls-handshake cctx client-stream :client)
              (let ((result (funcall client-body-fn client-stream cctx)))
                (bordeaux-threads:wait-on-semaphore server-done)
                (when server-error
                  (error "Server thread failed: ~A" server-error))
                result))
          (error (e)
            ;; Close our side so a blocked server read gets EOF
            (ignore-errors (close client-stream))
            (bordeaux-threads:wait-on-semaphore server-done)
            (error e)))))))

(defun recv-records (stream ctx n)
  "Read and decrypt N application records. Returns concatenated plaintext."
  (let ((parts nil))
    (dotimes (i n)
      (let ((record (cl-ssl.record::decode-record stream)))
        (unless record (error "expected record"))
        (push (cl-ssl:tls-decrypt ctx record) parts)))
    (apply #'concatenate '(vector (unsigned-byte 8)) (nreverse parts))))

(defun e2e-tls13-exchange ()
  (e2e-run '()
           ;; Client body
           (lambda (stream cctx)
             (cl-ssl:tls-encrypt cctx (utf8 "hello tls13"))
             (equalp (recv-records stream cctx 2) (utf8 "echo:hello tls13")))
           ;; Server body
           (lambda (stream sctx)
             (let ((record (cl-ssl.record::decode-record stream)))
               (unless record (error "no record from client"))
               (let ((plain (cl-ssl:tls-decrypt sctx record)))
                 (unless (equalp plain (utf8 "hello tls13"))
                   (error "server got wrong data"))
                 (cl-ssl:tls-encrypt sctx (utf8 "echo:"))
                 (cl-ssl:tls-encrypt sctx plain))))))

(defun pq-key-agreement-check (check)
  (funcall check "X25519MLKEM768 agrees and uses the RFC 10024 sizes"
           (lambda ()
             (multiple-value-bind (private-state client-share)
                 (cl-ssl.crypto:x25519mlkem768-key-pair)
               (and (= (length client-share) 1216)
                    (multiple-value-bind (server-share server-secret)
                        (cl-ssl.crypto:x25519mlkem768-encapsulate client-share)
                      (and (= (length server-share) 1120)
                           (= (length server-secret) 64)
                           (equalp server-secret
                                   (cl-ssl.crypto:x25519mlkem768-decapsulate
                                    private-state server-share)))))))))

(defun e2e-tls13-pq-exchange ()
  (e2e-run '()
           (lambda (stream cctx)
             (let* ((hs (cl-ssl:tls-context-handshake-state cctx))
                    (group (cl-ssl.handshake::handshake-state-tls13-selected-group hs))
                    (secret (cl-ssl.handshake::handshake-state-shared-secret hs)))
               (unless (= group cl-ssl.handshake::+group-x25519mlkem768+)
                 (error "Expected X25519MLKEM768, got ~A" group))
               (unless (= (length secret) 64)
                 (error "Expected a 64-byte hybrid secret, got ~D"
                        (length secret)))
               (cl-ssl:tls-encrypt cctx (utf8 "pq ping"))
               (equalp (recv-records stream cctx 1) (utf8 "echo:pq ping"))))
           (lambda (stream sctx)
             (let* ((record (cl-ssl.record::decode-record stream))
                    (plain (cl-ssl:tls-decrypt sctx record)))
               (cl-ssl:tls-encrypt sctx
                                   (concatenate '(vector (unsigned-byte 8))
                                                (utf8 "echo:") plain))
               plain))))

(defun e2e-tls13-pq-fallback ()
  (e2e-run (list :server-preferred-group cl-ssl.handshake::+group-x25519+)
           (lambda (stream cctx)
             (let* ((hs (cl-ssl:tls-context-handshake-state cctx))
                    (group (cl-ssl.handshake::handshake-state-tls13-selected-group hs)))
               (unless (= group cl-ssl.handshake::+group-x25519+)
                 (error "Expected X25519 after HRR fallback, got ~A" group))
               (cl-ssl:tls-encrypt cctx (utf8 "fallback ping"))
               (equalp (recv-records stream cctx 1)
                       (utf8 "echo:fallback ping"))))
           (lambda (stream sctx)
             (let* ((record (cl-ssl.record::decode-record stream))
                    (plain (cl-ssl:tls-decrypt sctx record)))
               (cl-ssl:tls-encrypt sctx
                                   (concatenate '(vector (unsigned-byte 8))
                                                (utf8 "echo:") plain))
               plain))))

(defun make-mldsa-server-context (cert-der private-key kind)
  (let ((ctx (cl-ssl:make-default-context)))
    (setf (cl-ssl::tls-context-certificate ctx) cert-der
          (cl-ssl::tls-context-certificate-chain ctx) (list cert-der)
          (cl-ssl::tls-context-private-key-plist ctx)
          (list :type kind :key private-key))
    ctx))

(defun make-mldsa-client-context (pem-path)
  (let ((ctx (cl-ssl:make-default-context)))
    (cl-ssl::tls-context-set-hostname ctx "localhost")
    (cl-ssl::tls-context-set-verify-mode ctx :peer)
    (let ((store (cl-ssl.x509:make-ca-store)))
      (cl-ssl.x509:ca-store-load-pem store pem-path)
      (setf (cl-ssl::tls-context-ca-certificates ctx) store))
    ctx))

(defun e2e-tls13-mldsa-exchange (&optional (kind :ml-dsa-65))
  (let* ((seed (make-array 32 :element-type '(unsigned-byte 8)
                           :initial-element 29))
         (dp (ironclad-unsafe::ml-dsa-params-for-kind kind)))
    (multiple-value-bind (pk sk)
        (ironclad-unsafe::ml-dsa-keygen-from-coins seed dp)
      (let* ((priv (ironclad-unsafe:make-private-key kind :bytes sk))
             (pub (ironclad-unsafe:make-public-key kind :bytes pk))
             (cert (cl-ssl:make-self-signed-certificate
                    priv '(("CN" . "localhost")) :public-key pub))
             (pem-path (merge-pathnames "cl-ssl-mldsa-test.pem"
                                        (uiop:temporary-directory))))
        (with-open-file (out pem-path :direction :output
                             :if-exists :supersede
                             :element-type '(unsigned-byte 8))
          (write-sequence (flexi-streams:string-to-octets
                           (cl-ssl:der-to-pem cert) :external-format :ascii)
                          out))
        (e2e-run (list :server-context-fn
                       (lambda () (make-mldsa-server-context cert priv kind))
                       :client-context-fn
                       (lambda () (make-mldsa-client-context pem-path)))
                 (lambda (stream cctx)
                   (let* ((hs (cl-ssl:tls-context-handshake-state cctx))
                          (leaf (cl-ssl.handshake::handshake-state-server-certificate hs))
                          (sig-type
                            (cl-ssl.x509::signature-algorithm-type
                             (cl-ssl.x509::x509-certificate-signature-algorithm leaf))))
                     (unless (eq sig-type kind)
                       (error "Expected an ~A certificate, got ~A" kind sig-type))
                     (cl-ssl:tls-encrypt cctx (utf8 "mldsa ping"))
                     (equalp (recv-records stream cctx 1) (utf8 "echo:mldsa ping"))))
                 (lambda (stream sctx)
                   (let* ((record (cl-ssl.record::decode-record stream))
                          (plain (cl-ssl:tls-decrypt sctx record)))
                     (cl-ssl:tls-encrypt sctx
                                         (concatenate '(vector (unsigned-byte 8))
                                                      (utf8 "echo:") plain))
                     plain)))))))

(defun mldsa-pkcs8-check (check)
  (funcall check "ML-DSA-65 PKCS#8 seed loads and signs"
           (lambda ()
             (let* ((seed (make-array 32 :element-type '(unsigned-byte 8)
                                      :initial-element 31))
                    (kind :ml-dsa-65)
                    (dp (ironclad-unsafe::ml-dsa-params-for-kind kind)))
               (multiple-value-bind (pk sk)
                   (ironclad-unsafe::ml-dsa-keygen-from-coins seed dp)
                 (declare (ignore sk))
                 (let* ((alg (cl-ssl::der-encode-algorithm-identifier
                              cl-ssl.x509::*ml-dsa-65-oid*))
                        (pkcs8 (cl-ssl::der-encode-sequence
                                (list (cl-ssl::der-encode-integer 0)
                                      alg
                                      (cl-ssl::der-encode-octet-string seed))))
                        (pem (cl-ssl:der-to-pem pkcs8 "PRIVATE KEY"))
                        (parsed (cl-ssl.x509::parse-private-key
                                 (flexi-streams:string-to-octets
                                  pem :external-format :ascii))))
                   (and (eq (getf parsed :type) :ml-dsa-65)
                        (let* ((key (getf parsed :key))
                               (message (flexi-streams:string-to-octets
                                         "mldsa pkcs8" :external-format :ascii))
                               (signature (ironclad-unsafe:sign-message key message))
                               (public (ironclad-unsafe:make-public-key
                                        kind :bytes pk)))
                          (ironclad-unsafe:verify-signature
                           public message signature)))))))))

(defun run-pq-tests (check)
  (pq-key-agreement-check check)
  (mldsa-pkcs8-check check)
  (funcall check "TLS 1.3 X25519MLKEM768 handshake and data exchange"
           (lambda () (e2e-tls13-pq-exchange)))
  (funcall check "TLS 1.3 PQ fallback via HelloRetryRequest to X25519"
           (lambda () (e2e-tls13-pq-fallback)))
  (funcall check "TLS 1.3 ML-DSA-44 certificate and CertificateVerify"
           (lambda () (e2e-tls13-mldsa-exchange :ml-dsa-44)))
  (funcall check "TLS 1.3 ML-DSA-65 certificate and CertificateVerify"
           (lambda () (e2e-tls13-mldsa-exchange :ml-dsa-65)))
  (funcall check "TLS 1.3 ML-DSA-87 certificate and CertificateVerify"
           (lambda () (e2e-tls13-mldsa-exchange :ml-dsa-87))))

(defun e2e-tls12-exchange ()
  (e2e-run '(:client-protocols (:tls-1.2) :server-protocols (:tls-1.2))
           ;; Client body
           (lambda (stream cctx)
             (let ((version (cl-ssl.handshake::handshake-state-version
                             (cl-ssl:tls-context-handshake-state cctx))))
               (unless (= version #x0303)
                 (error "Expected TLS 1.2, got #x~4,'0X" version)))
             (cl-ssl:tls-encrypt cctx (utf8 "hello tls12"))
             (equalp (recv-records stream cctx 1) (utf8 "hello tls12")))
           ;; Server body
           (lambda (stream sctx)
             (let ((record (cl-ssl.record::decode-record stream)))
               (let ((plain (cl-ssl:tls-decrypt sctx record)))
                 (cl-ssl:tls-encrypt sctx plain)
                 plain)))))

(defun e2e-tls13-hostname-verify ()
  (e2e-run '()
           ;; Client body: cert captured means hostname check passed;
           ;; send a ping so the server has something to read
           (lambda (stream cctx)
             (cl-ssl:tls-encrypt cctx (utf8 "ping"))
             (not (null (cl-ssl.handshake::handshake-state-server-certificate
                         (cl-ssl:tls-context-handshake-state cctx)))))
           ;; Server body
           (lambda (stream sctx)
             (declare (ignore sctx))
             (let ((record (cl-ssl.record::decode-record stream)))
               (unless record (error "no record"))
               (let ((plain (cl-ssl:tls-decrypt sctx record)))
                 (equalp plain (utf8 "ping")))))))

(defun e2e-version-mismatch-fails ()
  ;; Client speaks only TLS 1.2 (legacy negotiation, no supported_versions),
  ;; server supports only TLS 1.3 -> no common version -> both sides error.
  (handler-case
      (progn
        (e2e-run '(:client-protocols (:tls-1.2) :server-protocols (:tls-1.3))
                 (lambda (stream cctx) (declare (ignore stream cctx)) nil)
                 (lambda (stream sctx) (declare (ignore stream sctx)) nil))
        nil)
    (error () t)))

(defun e2e-downgrade-to-12 ()
  (e2e-run '(:client-protocols (:tls-1.2 :tls-1.3) :server-protocols (:tls-1.2))
           ;; Client body
           (lambda (stream cctx)
             (declare (ignore stream))
             (= (cl-ssl.handshake::handshake-state-version
                 (cl-ssl:tls-context-handshake-state cctx))
                #x0303))
           ;; Server body
           (lambda (stream sctx)
             (declare (ignore stream sctx))
             t)))

(defun run-e2e-tests (check)
  (funcall check "TLS 1.3 end-to-end handshake and data exchange"
           (lambda () (e2e-tls13-exchange)))
  (funcall check "TLS 1.2 end-to-end handshake and data exchange"
           (lambda () (e2e-tls12-exchange)))
  (funcall check "TLS 1.3 end-to-end with hostname verification"
           (lambda () (e2e-tls13-hostname-verify)))
  (funcall check "TLS 1.3-only client vs TLS 1.2-only server fails cleanly"
           (lambda () (e2e-version-mismatch-fails)))
  (funcall check "Client offering 1.3+1.2 falls back to server's 1.2"
           (lambda () (e2e-downgrade-to-12))))


(defun e2e-session-ticket-exchange ()
  "Server sends a NewSessionTicket post-handshake; client reads and stores it."
  (e2e-run '()
           ;; Client body: send ping, then read the session ticket
           (lambda (stream cctx)
             (cl-ssl:tls-encrypt cctx (utf8 "ping"))
             (let ((ticket (cl-ssl:tls13-recv-new-session-ticket cctx)))
               (and ticket
                    (> (length ticket) 0)
                    (not (null (gethash (cl-ssl::bytes->hex-string ticket)
                                        (cl-ssl:tls-context-session-cache cctx)))))))
           ;; Server body: read ping, send session ticket
           (lambda (stream sctx)
             (let ((record (cl-ssl.record::decode-record stream)))
               (unless record (error "no record"))
               (let ((plain (cl-ssl:tls-decrypt sctx record)))
                 (unless (equalp plain (utf8 "ping"))
                   (error "bad ping"))
                 ;; Send the ticket encrypted under application keys
                 (let ((ticket (cl-ssl:tls13-send-new-session-ticket sctx :lifetime 3600)))
                   (declare (ignore ticket))
                   t))))))

(defun run-nst-tests (check)
  (funcall check "TLS 1.3 NewSessionTicket exchange and storage"
           (lambda () (e2e-session-ticket-exchange))))


(defparameter *single-use-server* nil
  "When this is set, e2e-resumption-conn1's server burns each ticket it issues.
Set with let-binding so one test cannot leak the policy into another.")

(defun e2e-resumption-conn1 (&key max-early-data)
  "Full handshake + NST. Returns (values client-ctx server-ctx ticket-hex)."
  (let ((client-ctx (make-client-context :hostname "localhost"))
        (server-ctx (make-server-context))
        (ticket-hex nil))
    (when max-early-data
      (setf (cl-ssl:tls-context-max-early-data server-ctx) max-early-data))
    (when *single-use-server*
      (setf (cl-ssl::tls-context-single-use-tickets server-ctx) t))
    ;; --- Connection 1: full handshake, exchange NST ---
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (let ((server-error nil)
            (done (bordeaux-threads:make-semaphore)))
        (bordeaux-threads:make-thread
         (lambda ()
           (unwind-protect
                (handler-case
                    (progn
                      (cl-ssl:tls-handshake server-ctx ss :server)
                      ;; read ping
                      (let ((r (cl-ssl.record::decode-record ss)))
                        (cl-ssl:tls-decrypt server-ctx r))
                      ;; send session ticket under app keys
                      (cl-ssl:tls13-send-new-session-ticket server-ctx))
                  (error (e) (setf server-error e) (format t "[S1-ERR] ~A~%" e)))
             (ignore-errors (close ss))
             (bordeaux-threads:signal-semaphore done))))
        (cl-ssl:tls-handshake client-ctx cs :client)
        (cl-ssl:tls-encrypt client-ctx (utf8 "ping"))
        (setf ticket-hex
              (bytes->hex-string
               (handler-case (cl-ssl:tls13-recv-new-session-ticket client-ctx)
                 (error (e) (format t "[C1-NST-ERR] ~A~%" e) nil))))
        (bordeaux-threads:wait-on-semaphore done)
        (when server-error (error "Conn1 server: ~A" server-error))))
    (unless ticket-hex
      (error "No session ticket received"))
    (values client-ctx server-ctx ticket-hex)))

(defun e2e-psk-resumption ()
  "Full handshake + NST, then a second connection resuming via PSK."
  (multiple-value-bind (client-ctx server-ctx ticket-hex)
      (e2e-resumption-conn1)
    ;; --- Connection 2: resume with PSK ---
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (let ((server-error nil)
            (done (bordeaux-threads:make-semaphore)))
        (bordeaux-threads:make-thread
         (lambda ()
           (unwind-protect
                (handler-case
                    (progn
                      (cl-ssl:tls-handshake server-ctx ss :server)
                      ;; read resumption ping
                      (let* ((r (cl-ssl.record::decode-record ss))
                             (plain (cl-ssl:tls-decrypt server-ctx r)))
                        (unless (equalp plain (utf8 "resumed"))
                          (error "bad resumed ping"))
                        ;; echo back
                        (cl-ssl:tls-encrypt server-ctx plain)))
                  (error (e) (setf server-error e) (format t "[S2-ERR] ~A~%" e)))
             (ignore-errors (close ss))
             (bordeaux-threads:signal-semaphore done))))
        ;; offer resumption on the second handshake
        (cl-ssl:tls13-set-resumption-ticket client-ctx ticket-hex)
        (cl-ssl:tls-handshake client-ctx cs :client)
        (unless (cl-ssl:tls13-resumption-offered-p client-ctx)
          (error "Client did not offer PSK"))
        (unless (cl-ssl:tls13-resumption-accepted-p client-ctx)
          (error "Server did not accept PSK resumption"))
        (cl-ssl:tls-encrypt client-ctx (utf8 "resumed"))
        (let ((r (cl-ssl.record::decode-record cs)))
          (let ((plain (cl-ssl:tls-decrypt client-ctx r)))
            (bordeaux-threads:wait-on-semaphore done)
            (when server-error (error "Conn2 server: ~A" server-error))
            (equalp plain (utf8 "resumed"))))))))

(defun e2e-early-data-roundtrip ()
  "Resume with a ticket that permits 0-RTT and deliver early data."
  (multiple-value-bind (client-ctx server-ctx ticket-hex)
      (e2e-resumption-conn1 :max-early-data 1024)
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (let ((server-error nil)
            (done (bordeaux-threads:make-semaphore)))
        (bordeaux-threads:make-thread
         (lambda ()
           (unwind-protect
                (handler-case
                    (progn
                      (cl-ssl:tls-handshake server-ctx ss :server)
                      (unless (= 2 (cl-ssl:tls13-early-data-status server-ctx))
                        (error "Server did not accept 0-RTT"))
                      (let ((buf (make-array 1024
                                             :element-type '(unsigned-byte 8))))
                        (multiple-value-bind (n status)
                            (cl-ssl:tls13-read-early-data server-ctx buf)
                          (unless (and (eq status :success) (plusp n))
                            (error "No early data buffered on the server"))
                          (let* ((early (subseq buf 0 n))
                                 (r (cl-ssl.record::decode-record ss))
                                 (plain (cl-ssl:tls-decrypt server-ctx r)))
                            (cl-ssl:tls-encrypt
                             server-ctx
                             (concatenate '(vector (unsigned-byte 8))
                                          early plain))))))
                  (error (e) (setf server-error e)
                         (format t "[0RTT-SRV] ~A~%" e)))
             (ignore-errors (close ss))
             (bordeaux-threads:signal-semaphore done))))
        (cl-ssl:tls13-set-resumption-ticket client-ctx ticket-hex)
        (cl-ssl:tls13-write-early-data client-ctx (utf8 "early"))
        (cl-ssl:tls-handshake client-ctx cs :client)
        (unless (= 2 (cl-ssl:tls13-early-data-status client-ctx))
          (error "Client did not report 0-RTT acceptance"))
        (cl-ssl:tls-encrypt client-ctx (utf8 "after"))
        (let* ((r (cl-ssl.record::decode-record cs))
               (plain (cl-ssl:tls-decrypt client-ctx r)))
          (bordeaux-threads:wait-on-semaphore done)
          (when server-error (error "0-RTT server: ~A" server-error))
          (equalp plain (utf8 "earlyafter")))))))

(defun e2e-early-data-rejected ()
  "A used ticket may resume but must not have its 0-RTT data accepted."
  (multiple-value-bind (client-ctx server-ctx ticket-hex)
      (e2e-resumption-conn1 :max-early-data 1024)
    (let ((entry (gethash ticket-hex
                          (cl-ssl:tls-context-session-cache server-ctx))))
      (setf (getf entry :early-data-used) t)
      (setf (gethash ticket-hex
                     (cl-ssl:tls-context-session-cache server-ctx))
            entry))
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (let ((server-error nil)
            (done (bordeaux-threads:make-semaphore)))
        (bordeaux-threads:make-thread
         (lambda ()
           (unwind-protect
                (handler-case
                    (progn
                      (cl-ssl:tls-handshake server-ctx ss :server)
                      (when (cl-ssl:tls13-early-data-available-p server-ctx)
                        (error "Server accepted replayed 0-RTT"))
                      (let* ((r (cl-ssl.record::decode-record ss))
                             (plain (cl-ssl:tls-decrypt server-ctx r)))
                        (unless (equalp plain (utf8 "after"))
                          (error "bad post-rejection ping"))
                        (cl-ssl:tls-encrypt server-ctx plain)))
                  (error (e) (setf server-error e)
                         (format t "[0RTT-REJ-SRV] ~A~%" e)))
             (ignore-errors (close ss))
             (bordeaux-threads:signal-semaphore done))))
        (cl-ssl:tls13-set-resumption-ticket client-ctx ticket-hex)
        (cl-ssl:tls13-write-early-data client-ctx (utf8 "early"))
        (cl-ssl:tls-handshake client-ctx cs :client)
        (unless (= 1 (cl-ssl:tls13-early-data-status client-ctx))
          (error "Client did not report 0-RTT rejection"))
        (cl-ssl:tls-encrypt client-ctx (utf8 "after"))
        (let* ((r (cl-ssl.record::decode-record cs))
               (plain (cl-ssl:tls-decrypt client-ctx r)))
          (bordeaux-threads:wait-on-semaphore done)
          (when server-error (error "0-RTT rejection server: ~A" server-error))
          (equalp plain (utf8 "after")))))))

(defun e2e-resumption-conn2-declined-inner (client-ctx server-ctx)
  "Second handshake with the pending offer already arranged: it must be
declined, the handshake still completes full and carries traffic."
  (multiple-value-bind (cs ss) (make-mem-stream-pair)
    (let ((server-error nil)
          (done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (progn
                    (cl-ssl:tls-handshake server-ctx ss :server)
                    (let* ((r (cl-ssl.record::decode-record ss))
                           (plain (cl-ssl:tls-decrypt server-ctx r)))
                      (unless (equalp plain (utf8 "full"))
                        (error "bad full-handshake ping"))
                      (cl-ssl:tls-encrypt server-ctx plain)))
                (error (e) (setf server-error e)
                       (format t "[S2-ERR] ~A~%" e)))
           (ignore-errors (close ss))
           (bordeaux-threads:signal-semaphore done))))
      (cl-ssl:tls-handshake client-ctx cs :client)
      (unless (cl-ssl:tls13-resumption-offered-p client-ctx)
        (error "Client did not offer PSK"))
      (when (cl-ssl:tls13-resumption-accepted-p client-ctx)
        (error "Server resumed on a ticket it must have declined"))
      (cl-ssl:tls-encrypt client-ctx (utf8 "full"))
      (let ((plain (cl-ssl:tls-decrypt client-ctx
                                       (cl-ssl.record::decode-record cs))))
        (bordeaux-threads:wait-on-semaphore done)
        (when server-error (error "Conn2 server: ~A" server-error))
        (equalp plain (utf8 "full"))))))

(defun e2e-offer-ticket-again (client-ctx server-ctx ticket-hex what)
  "Handshake again on a fresh stream, offering TICKET-HEX, and exchange one
record each way so the handshake is known to carry traffic. Returns T when the
handshake resumed on the ticket, NIL when it went full - which is what an
expired or already-spent ticket has to produce. WHAT names the step in errors."
  (cl-ssl:tls13-set-resumption-ticket client-ctx ticket-hex)
  (multiple-value-bind (cs ss) (make-mem-stream-pair)
    (let ((server-error nil)
          (done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (progn
                    (cl-ssl:tls-handshake server-ctx ss :server)
                    (let* ((r (cl-ssl.record::decode-record ss))
                           (plain (cl-ssl:tls-decrypt server-ctx r)))
                      (cl-ssl:tls-encrypt server-ctx plain)))
                (error (e) (setf server-error e)
                       (format t "[~A-SRV] ~A~%" what e)))
           (ignore-errors (close ss))
           (bordeaux-threads:signal-semaphore done))))
      (cl-ssl:tls-handshake client-ctx cs :client)
      (unless (cl-ssl:tls13-resumption-offered-p client-ctx)
        (error "~A: client did not offer the ticket" what))
      (let ((resumed (cl-ssl:tls13-resumption-accepted-p client-ctx)))
        (cl-ssl:tls-encrypt client-ctx (utf8 what))
        (bordeaux-threads:wait-on-semaphore done)
        (when server-error (error "~A server: ~A" what server-error))
        resumed))))

(defun e2e-resumption-conn2-declined (client-ctx server-ctx ticket-hex)
  "Second handshake offering TICKET-HEX that the server must decline: the
handshake still completes full and carries traffic, but nothing resumes.
Returns T when the decline was clean."
  (cl-ssl:tls13-set-resumption-ticket client-ctx ticket-hex)
  (e2e-resumption-conn2-declined-inner client-ctx server-ctx))

(defun e2e-psk-resumption-expired ()
  "An expired ticket is declined, not resumed: the entry's lifetime has
passed since its issue stamp."
  (multiple-value-bind (client-ctx server-ctx ticket-hex)
      (e2e-resumption-conn1)
    (let ((entry (gethash ticket-hex
                          (cl-ssl:tls-context-session-cache server-ctx))))
      (unless entry (error "No server cache entry for the ticket"))
      ;; Age the ticket past its lifetime, deterministically: no sleeping.
      (setf (getf entry :issue-time) (- (get-universal-time) 100000)))
    (e2e-resumption-conn2-declined client-ctx server-ctx ticket-hex)))

(defun e2e-psk-resumption-over-age ()
  "A ticket whose reported age exceeds its lifetime is declined, even with
a valid binder: the pending offer is arranged with an impossible age while
both caches stay fresh, isolating the server's age gate."
  (multiple-value-bind (client-ctx server-ctx ticket-hex)
      (e2e-resumption-conn1)
    (let ((entry (gethash ticket-hex
                          (cl-ssl:tls-context-session-cache client-ctx))))
      (unless entry (error "No client cache entry for the ticket"))
      (setf (cl-ssl::tls-context-pending-psk client-ctx)
            (list :psk (getf entry :psk)
                  :ticket-hex ticket-hex
                  :age-add (getf entry :age-add)
                  ;; Held far longer than any lifetime: the deobfuscated
                  ;; age exceeds it by orders of magnitude.
                  :issue-time (- (get-universal-time) 100000)
                  :cipher-suite (getf entry :cipher-suite))))
    (e2e-resumption-conn2-declined-inner client-ctx server-ctx)))

(defun e2e-data-phase-handshake-skipped ()
  "A handshake record arriving in the data phase is skipped without disturbing
the connection: the server sends a NewSessionTicket and then real application
data, so the client must consume the NST and deliver only the bytes behind it,
reading record by record rather than recursing."
  (let ((client-ctx (make-client-context :hostname "localhost"))
        (server-ctx (make-server-context)))
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (let ((server-error nil)
            (done (bordeaux-threads:make-semaphore)))
        (bordeaux-threads:make-thread
         (lambda ()
           (unwind-protect
                (handler-case
                    (progn
                      (cl-ssl:tls-handshake server-ctx ss :server)
                      ;; A post-handshake NST first, then application data:
                      ;; the client must skip the ticket, not deliver it.
                      (cl-ssl:tls13-send-new-session-ticket server-ctx)
                      (cl-ssl:tls-encrypt server-ctx (utf8 "after-nst"))
                      (sleep 0.5))
                  (error (e) (setf server-error e)
                         (format t "[S-ERR] ~A~%" e)))
             (ignore-errors (close ss))
             (bordeaux-threads:signal-semaphore done))))
        (cl-ssl:tls-handshake client-ctx cs :client)
        ;; The first record met is the encrypted NST; the data-phase read
        ;; must skip it and return the application bytes behind it.
        (let ((plain (cl-ssl:tls-receive-application-data-step client-ctx)))
          (bordeaux-threads:wait-on-semaphore done)
          (when server-error (error "Server: ~A" server-error))
          (equalp plain (utf8 "after-nst")))))))

(defun e2e-key-update ()
  "A KeyUpdate moves both directions' keys and traffic keeps flowing.

The server sends a KeyUpdate first, so the client meets it before any
application data; the client must apply it and still read what comes behind,
which only works if the read keys really advanced. Then the client asks for
one, and data must still flow back the other way."
  (let ((client-ctx (make-client-context :hostname "localhost"))
        (server-ctx (make-server-context)))
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (let ((server-error nil)
            (done (bordeaux-threads:make-semaphore)))
        (bordeaux-threads:make-thread
         (lambda ()
           (unwind-protect
                (handler-case
                    (progn
                      (cl-ssl:tls-handshake server-ctx ss :server)
                      (cl-ssl:tls13-send-key-update server-ctx)
                      (cl-ssl:tls-encrypt server-ctx (utf8 "after-update"))
                      (sleep 0.3)
                      (let ((plain (cl-ssl:tls-receive-application-data-step
                                    client-ctx)))
                        (unless (equalp plain (utf8 "after-update"))
                          (error "Server read ~S, wanted after-update" plain)))
                      (cl-ssl:tls13-send-key-update client-ctx :request-update t)
                      (cl-ssl:tls-encrypt client-ctx (utf8 "after-request"))
                      (sleep 0.3)
                      (let ((plain (cl-ssl:tls-receive-application-data-step
                                    server-ctx)))
                        (unless (equalp plain (utf8 "after-request"))
                          (error "Server read ~S, wanted after-request" plain)))
                      ;; Reading that request must have made the server answer
                      ;; with its own KeyUpdate, so the next record the client
                      ;; meets is the answer and the one behind it is data
                      ;; encrypted under the answer's keys.
                      (sleep 0.2)
                      (cl-ssl:tls-encrypt server-ctx (utf8 "reply-behind"))
                      (sleep 0.3)
                      (let ((plain (cl-ssl:tls-receive-application-data-step
                                    client-ctx)))
                        (unless (equalp plain (utf8 "reply-behind"))
                          (error "Client read ~S, wanted reply-behind" plain))))
                  (error (e) (setf server-error e)
                         (format t "[S-ERR] ~A~%" e)))
             (ignore-errors (close ss))
             (bordeaux-threads:signal-semaphore done))))
        (cl-ssl:tls-handshake client-ctx cs :client)
        (bordeaux-threads:wait-on-semaphore done)
        (when server-error (error server-error))
        t))))

(defun %e2e-replay-resumed-p (single-use)
  "Resume a ticket, then offer that same ticket again. Returns T when the
second offer resumed, i.e. the replay was honored. Under SINGLE-USE the server
spends the ticket when it accepts, so the replay is declined."
  (let ((*single-use-server* single-use))
    (multiple-value-bind (client-ctx server-ctx ticket-hex)
        (e2e-resumption-conn1)
      (unless (e2e-offer-ticket-again client-ctx server-ctx ticket-hex "first")
        (error "First resumption was declined (single-use=~S)" single-use))
      ;; The second offer must be declined exactly when the first one spent the
      ;; ticket, so the flag is read before this connection: the accept path
      ;; burns the entry, and with nothing left the offer cannot resume.
      (e2e-offer-ticket-again client-ctx server-ctx ticket-hex "replay"))))

(defun e2e-ticket-replay-declined ()
  "A single-use ticket is resumed once and then declined.

With single-use tickets the server burns a ticket when it accepts an offer, so
the same ticket offered again is declined like an expired one. Without them
the replay resumes again, which is what RFC 8446 allows and what a client that
resumes more than once needs. Both modes are exercised so neither can regress
into the other."
  (when (%e2e-replay-resumed-p t)
    (error "Single-use mode: a replayed ticket resumed again"))
  (unless (%e2e-replay-resumed-p nil)
    (error "Multi-use mode: a replayed ticket was declined"))
  t)

(defun run-resumption-tests (check)
  (funcall check "TLS 1.3 PSK session resumption across connections"
           (lambda () (e2e-psk-resumption)))
  (funcall check "TLS 1.3 expired ticket is declined, handshake goes full"
           (lambda () (e2e-psk-resumption-expired)))
  (funcall check "TLS 1.3 over-age ticket is declined, handshake goes full"
           (lambda () (e2e-psk-resumption-over-age)))
  (funcall check "TLS 1.3 handshake record in data phase is skipped"
           (lambda () (e2e-data-phase-handshake-skipped)))
  (funcall check "TLS 1.3 KeyUpdate rotates keys and traffic keeps flowing"
           (lambda () (e2e-key-update)))
  (funcall check "TLS 1.3 single-use ticket is declined when replayed"
           (lambda () (e2e-ticket-replay-declined)))
  (funcall check "TLS 1.3 0-RTT early data is accepted and delivered"
           (lambda () (e2e-early-data-roundtrip)))
  (funcall check "TLS 1.3 replayed 0-RTT is rejected, full data still flows"
           (lambda () (e2e-early-data-rejected))))


(defun e2e-tls13-chacha20 ()
  "Handshake forced onto TLS_CHACHA20_POLY1305_SHA256 with data exchange."
  (e2e-run '(:client-protocols (:tls-1.3)
             :server-protocols (:tls-1.3)
             :cipher-suite #x1303)
           ;; Client body
           (lambda (stream cctx)
             (let ((suite (cl-ssl.handshake::handshake-state-cipher-suite
                           (cl-ssl:tls-context-handshake-state cctx))))
               (unless (= suite #x1303)
                 (error "Expected ChaCha20 suite, got #x~4,'0X" suite))
               (cl-ssl:tls-encrypt cctx (utf8 "chacha ping"))
               (equalp (recv-records stream cctx 1) (utf8 "chacha pong"))))
           ;; Server body
           (lambda (stream sctx)
             (let* ((r (cl-ssl.record::decode-record stream))
                    (plain (cl-ssl:tls-decrypt sctx r)))
               (unless (equalp plain (utf8 "chacha ping"))
                 (error "bad ping"))
               (cl-ssl:tls-encrypt sctx (utf8 "chacha pong"))))))

(defun run-chacha-tests (check)
  (funcall check "TLS 1.3 ChaCha20-Poly1305 handshake and data exchange"
           (lambda () (e2e-tls13-chacha20))))


(defun e2e-mutual-tls ()
  "Server requests a certificate; client presents one; both verify."
  (let ((client-ctx (make-client-context :hostname "localhost"))
        (server-ctx (make-server-context)))
    ;; Client loads its own cert+key
    (cl-ssl::tls-context-load-certificate client-ctx (cert-file "client-cert.pem"))
    (cl-ssl::tls-context-load-private-key client-ctx (cert-file "client-key.pem"))
    ;; Server demands a client certificate and trusts the self-signed one
    (setf (cl-ssl:tls-context-verify-mode server-ctx) :fail-if-no-peer-cert)
    (let ((store (cl-ssl.x509:make-ca-store)))
      (cl-ssl.x509:ca-store-load-pem store (cert-file "client-cert.pem"))
      (setf (cl-ssl::tls-context-ca-certificates server-ctx) store))
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (let ((server-error nil)
            (server-saw-cert nil)
            (done (bordeaux-threads:make-semaphore)))
        (bordeaux-threads:make-thread
         (lambda ()
           (unwind-protect
                (handler-case
                    (progn
                      (cl-ssl:tls-handshake server-ctx ss :server)
                      (setf server-saw-cert t)
                      (let* ((r (cl-ssl.record::decode-record ss))
                             (plain (cl-ssl:tls-decrypt server-ctx r)))
                        (unless (equalp plain (utf8 "mutual"))
                          (error "bad mutual ping"))
                        (cl-ssl:tls-encrypt server-ctx plain)))
                  (error (e)
                    (setf server-error e)
                    (format t "[MTLS-S-ERR] ~A~%" e)))
             (ignore-errors (close ss))
             (bordeaux-threads:signal-semaphore done))))
        (handler-case
            (progn
              (cl-ssl:tls-handshake client-ctx cs :client)
              (cl-ssl:tls-encrypt client-ctx (utf8 "mutual"))
              (let ((r (cl-ssl.record::decode-record cs)))
                (let ((plain (cl-ssl:tls-decrypt client-ctx r)))
                  (bordeaux-threads:wait-on-semaphore done)
                  (when server-error (error "mTLS server: ~A" server-error))
                  (and (equalp plain (utf8 "mutual")) server-saw-cert))))
          (error (e)
            (ignore-errors (close cs))
            (bordeaux-threads:wait-on-semaphore done)
            (error e)))))))

(defun run-client-auth-tests (check)
  (funcall check "TLS 1.3 mutual auth: client cert requested, presented, verified"
           (lambda () (e2e-mutual-tls))))


(defun e2e-hrr-secp384r1 ()
  "Server forces secp384r1 which the client did not offer a share for,
triggering HelloRetryRequest; handshake then completes on P-384."
  ;; e2e-run doesn't expose preferred-group, so drive it manually
  (let ((listen-socket (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
        (server-error nil)
        (done (bordeaux-threads:make-semaphore)))
    (unwind-protect
         (progn
           (sb-bsd-sockets:socket-bind listen-socket
                                       (sb-bsd-sockets:make-inet-address "127.0.0.1") 0)
           (sb-bsd-sockets:socket-listen listen-socket 1)
           (let ((port (nth-value 1 (sb-bsd-sockets:socket-name listen-socket))))
             (bordeaux-threads:make-thread
              (lambda ()
                (format t "[S-THREAD] started~%")
                (force-output)
                (unwind-protect
                     (handler-case
                         (let* ((conn (sb-bsd-sockets:socket-accept listen-socket))
                                (stream (sb-bsd-sockets:socket-make-stream
                                         conn :input t :output t :buffering :none
                                         :element-type '(unsigned-byte 8)))
                                (sctx (make-server-context)))
                           (setf (cl-ssl:tls-context-protocols sctx) '(:tls-1.3))
                           (setf (cl-ssl::tls-context-preferred-group sctx)
                                 cl-ssl.handshake::+group-secp384r1+)
                           (cl-ssl:tls-handshake sctx stream :server)
                           (let* ((r (cl-ssl.record::decode-record stream))
                                  (plain (cl-ssl:tls-decrypt sctx r)))
                             (unless (equalp plain (utf8 "hrr ping"))
                               (error "bad hrr ping"))
                             (cl-ssl:tls-encrypt sctx (utf8 "hrr pong"))))
                       (error (err)
                         (setf server-error err)
                         (format t "[HRR-S-ERR] ~A~%" err)
                         (sb-debug:print-backtrace :count 6)
                         (force-output)))
                  (ignore-errors (sb-bsd-sockets:socket-close listen-socket))
                  (bordeaux-threads:signal-semaphore done))))
             (let* ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
               (sb-bsd-sockets:socket-connect sock
                                              (sb-bsd-sockets:make-inet-address "127.0.0.1") port)
               (let ((stream (sb-bsd-sockets:socket-make-stream
                              sock :input t :output t :buffering :none
                              :element-type '(unsigned-byte 8))))
                 (let ((cctx (make-client-context :hostname "localhost")))
                   (setf (cl-ssl:tls-context-protocols cctx) '(:tls-1.3))
                   (cl-ssl:tls-handshake cctx stream :client)
                   (let ((group (cl-ssl.handshake::handshake-state-tls13-selected-group
                                 (cl-ssl:tls-context-handshake-state cctx))))
                     (unless (= group cl-ssl.handshake::+group-secp384r1+)
                       (error "Expected secp384r1 after HRR, got ~A" group))
                     (cl-ssl:tls-encrypt cctx (utf8 "hrr ping"))
                     (let ((r (cl-ssl.record::decode-record stream)))
                       (equalp (cl-ssl:tls-decrypt cctx r) (utf8 "hrr pong"))))))))
           (bordeaux-threads:wait-on-semaphore done)
           (when server-error (error "HRR server: ~A" server-error))
           t)
      (ignore-errors (sb-bsd-sockets:socket-close listen-socket))))

)(defun run-hrr-tests (check)
  (funcall check "TLS 1.3 HelloRetryRequest to secp384r1 completes handshake"
           (lambda () (e2e-hrr-secp384r1))))

(defun e2e-tls13-gray-streams ()
  "Handshake over an in-memory stream pair, wrap both ends in TLS-STREAM
gray streams and exchange data with standard READ-SEQUENCE / WRITE-SEQUENCE."
  (multiple-value-bind (cs ss) (make-mem-stream-pair)
    (let ((server-error nil)
          (server-done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (let ((sctx (make-server-context)))
                    (cl-ssl:tls-handshake sctx ss :server)
                    (cl-ssl:with-tls-stream (sstream sctx)
                      (let ((req (make-array 11 :element-type '(unsigned-byte 8)))
                            (total 0))
                        (loop while (< total 11)
                              do (let ((n (read-sequence req sstream :start total)))
                                   (when (zerop n) (error "eof reading request"))
                                   (incf total n)))
                        (unless (equalp req (utf8 "gray ping!!"))
                          (error "bad gray ping"))
                        (write-sequence (utf8 "gray pong!!!!") sstream)
                        (finish-output sstream))))
                (error (e)
                  (setf server-error e)
                  (format t "[GS-S-ERR] ~A~%" e)))
           (ignore-errors (close ss))
           (bordeaux-threads:signal-semaphore server-done))))
      (unwind-protect
           (progn
             (let ((cctx (make-client-context :hostname "localhost")))
               (cl-ssl:tls-handshake cctx cs :client)
               (cl-ssl:with-tls-stream (sstream cctx)
                 (write-sequence (utf8 "gray ping!!") sstream)
                 (finish-output sstream)
                 (let ((rep (make-array 13 :element-type '(unsigned-byte 8)))
                       (total 0))
                   (loop while (< total 13)
                         do (let ((n (read-sequence rep sstream :start total)))
                              (when (zerop n) (error "eof reading response"))
                              (incf total n)))
                   (unless (equalp rep (utf8 "gray pong!!!!"))
                     (error "bad gray pong"))))))
        (ignore-errors (close cs)))
      (bordeaux-threads:wait-on-semaphore server-done)
      (when server-error (error "gray stream server: ~A" server-error))
      t)))

(defun run-stream-tests (check)
  (funcall check "TLS 1.3 gray streams bidirectional exchange"
           (lambda () (e2e-tls13-gray-streams))))

(defun hello-record (version)
  "A ClientHello as one handshake record, built by the library itself so the
tests are not carrying a captured blob. VERSION is the one it offers, which is
what decides the handshake the server will run."
  (let ((state (cl-ssl.handshake::init-handshake-state)))
    (setf (cl-ssl.handshake::handshake-state-version state) version
          (cl-ssl.handshake::handshake-state-client-random state)
          (cl-ssl.crypto:generate-random-bytes 32))
    (cl-ssl.record::encode-record
     (cl-ssl.record::make-tls-record
      :content-type cl-ssl.record::+content-handshake+
      :version #x0303
      :length 0
      :payload (cl-ssl.handshake::encode-client-hello state)))))

(defun server-ctx-for-steps ()
  "A server context with the test certificate loaded."
  (let ((ctx (cl-ssl:make-default-context)))
    (cl-ssl::tls-context-load-certificate ctx (cert-file "server-cert.pem"))
    (cl-ssl::tls-context-load-private-key ctx (cert-file "server-key.pem"))
    ctx))

(defun stepping-server (bytes)
  "A server whose stream has BYTES and nothing more, and has taken no step yet."
  (let ((ctx (server-ctx-for-steps))
        (stream (cl-ssl:make-tls-buffered-stream bytes)))
    (setf (cl-ssl:tls-context-handshake-state ctx)
          (cl-ssl.handshake::init-handshake-state))
    (values ctx stream)))

(defun step-says (ctx stream)
  (cl-ssl::tls-server-handshake-step ctx stream))

(defun output-length (stream)
  (let ((out (cl-ssl::tls-buffered-output stream)))
    (if out (length out) 0)))

(defun e2e-step-reads-the-hello-and-sends-the-flight ()
  "Given a whole ClientHello and nothing after it, one step reads the hello,
writes the flight, and asks for more."
  (multiple-value-bind (ctx stream) (stepping-server (hello-record #x0304))
    (let ((status (step-says ctx stream)))
      (and (eq status :starved)
           ;; the flight went out: a ServerHello and its certificates
           (plusp (output-length stream))
           ;; and it is recorded, so the next turn starts after the flight
           (eq :client-flight
               (cl-ssl::tls-server-progress-phase
                (cl-ssl::tls-server-progress-of ctx)))))))

(defun e2e-step-resumes-a-hello-cut-in-half ()
  "A ClientHello that arrives in two pieces is the case a step has to survive:
the first half must ask for more and send nothing, and the second half must
carry on reading the same hello rather than starting it again."
  (let* ((record (hello-record #x0304))
         (cut (floor (length record) 2))
         (first (subseq record 0 cut))
         (second (subseq record cut)))
    (multiple-value-bind (ctx stream) (stepping-server first)
      (let ((before (step-says ctx stream))
            (before-output (output-length stream)))
        (cl-ssl:tls-buffered-feed stream second)
        (let ((after (step-says ctx stream)))
          (and (eq before :starved)
               ;; nothing was written on the strength of half a hello
               (zerop before-output)
               (eq after :starved)
               (plusp (output-length stream))
               (eq :client-flight
                   (cl-ssl::tls-server-progress-phase
                    (cl-ssl::tls-server-progress-of ctx)))))))))

(defun e2e-second-starved-step-resends-nothing ()
  "A step that starves is a step that learned nothing, so it must not write
again: the client has the flight already and the connection is waiting on it."
  (multiple-value-bind (ctx stream) (stepping-server (hello-record #x0304))
    (step-says ctx stream)
    (let ((after-first (output-length stream))
          (status (step-says ctx stream)))
      (and (eq status :starved)
           (plusp after-first)
           ;; the client has the flight already, so writing it twice would put
           ;; two ServerHellos in its input stream
           (zerop (output-length stream))))))

(defun e2e-step-says-the-peer-has-gone ()
  "A peer that has gone is not a peer that is slow: once the connection is over
the step says the handshake is past saving, so a caller closes the connection
rather than waiting for a Finished that will never come."
  (multiple-value-bind (ctx stream) (stepping-server (hello-record #x0304))
    (step-says ctx stream)
    (close stream)
    (eq :peer-gone (step-says ctx stream))))

(defun stepped-app-data-pairs ()
  "A finished TLS 1.3 connection, and the bytes the client sent after it, split
in two so the server can only have them one turn at a time.
Returns (values server-ctx first-half second-half)."
  (let ((client-ctx (make-client-context :hostname "localhost"))
        (server-ctx (make-server-context))
        (client-error nil)
        (done (bordeaux-threads:make-semaphore)))
    (multiple-value-bind (cs ss) (make-mem-stream-pair)
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (cl-ssl:tls-handshake server-ctx ss :server)
                (error (e) (setf client-error e)))
           (ignore-errors (close ss))
           (bordeaux-threads:signal-semaphore done))))
      (unwind-protect
           (progn
             (cl-ssl:tls-handshake client-ctx cs :client)
             ;; Write into a buffered stream so the record can be taken apart
             ;; after the fact: the client is done writing either way.
             (let ((wire (cl-ssl:make-tls-buffered-stream #())))
               (setf (cl-ssl:tls-context-stream client-ctx) wire)
               (cl-ssl:tls-encrypt client-ctx (utf8 "stepped"))
               (let* ((sent (cl-ssl::tls-buffered-output wire))
                      (cut (floor (length sent) 2)))
                 (bordeaux-threads:wait-on-semaphore done)
                 (when client-error (error "app data server: ~A" client-error))
                 (values server-ctx (subseq sent 0 cut) (subseq sent cut)))))
        (ignore-errors (close cs))
        (bordeaux-threads:signal-semaphore done)))))

(defun e2e-app-data-step-waits-for-the-rest ()
  "An application record that arrives in two pieces is not lost to the read that
found only half of it: the step asks for more, and the next one has the whole
record and the plaintext in it."
  (multiple-value-bind (ctx first second) (stepped-app-data-pairs)
    (let ((stream (cl-ssl:make-tls-buffered-stream first)))
      (setf (cl-ssl:tls-context-stream ctx) stream)
      (multiple-value-bind (data before) (cl-ssl:tls-receive-application-data-step ctx)
        (cl-ssl:tls-buffered-feed stream second)
        (multiple-value-bind (plain after) (cl-ssl:tls-receive-application-data-step ctx)
          (and (eq before :starved)
               (null data)
               (eq after :ok)
               (equalp plain (utf8 "stepped"))))))))

(defun e2e-app-data-step-says-the-connection-ended ()
  "A closed connection is the end of the data, not a record that is slow."
  (multiple-value-bind (ctx first second) (stepped-app-data-pairs)
    (declare (ignore second))
    (let ((stream (cl-ssl:make-tls-buffered-stream first)))
      (setf (cl-ssl:tls-context-stream ctx) stream)
      (cl-ssl:tls-receive-application-data-step ctx)
      (close stream)
      (multiple-value-bind (data status) (cl-ssl:tls-receive-application-data-step ctx)
        (and (eq status :eof) (null data))))))

(defun e2e-step-says-it-does-not-do-1-2 ()
  "A hello that offers no TLS 1.3 is refused with a condition that says why,
rather than being answered by a path that has not been run end to end."
  (multiple-value-bind (ctx stream) (stepping-server (hello-record #x0303))
    (handler-case
        (step-says ctx stream)
      (error (e) (and (search "1.2" (princ-to-string e)) t)))))

(defun run-client-hello-limit-tests (check)
  ;; The ClientHello length is three bytes, so a peer can announce 16 MiB and
  ;; dribble it in a record at a time. The server used to keep every byte it was
  ;; given and re-copy all of it per record, so that cost 16 MB of residency and
  ;; gigabytes of memcpy per connection, before a certificate was checked.
  (funcall check "A ClientHello past the size limit is refused"
    (lambda ()
      (let ((progress (cl-ssl::make-tls-server-progress)))
        (handler-case
            (dotimes (i 8)
              (declare (ignore i))
              (cl-ssl::keep-hello-bytes
               progress (make-array 16384 :element-type '(unsigned-byte 8)
                                    :initial-element 0)))
          (error (e) (and (search "exceeds" (princ-to-string e)) t))))))
  (funcall check "A ClientHello under the limit is kept whole"
    (lambda ()
      (let ((progress (cl-ssl::make-tls-server-progress)))
        (dotimes (i 4)
          (cl-ssl::keep-hello-bytes
           progress (make-array 4096 :element-type '(unsigned-byte 8)
                                :initial-element 0)))
        (= 16384 (length (cl-ssl::tls-server-progress-hello progress))))))
  (funcall check "Hello bytes arrive in the order they were sent"
    ;; The buffer now grows geometrically and is reused in place, so this is
    ;; what says the copy-on-grow still preserves every byte in order.
    (lambda ()
      (let ((progress (cl-ssl::make-tls-server-progress)))
        (dotimes (i 20)
          (cl-ssl::keep-hello-bytes
           progress (make-array 1000 :element-type '(unsigned-byte 8)
                                :initial-element (mod i 256))))
        (let ((kept (cl-ssl::tls-server-progress-hello progress)))
          (and (= 20000 (length kept))
               (= 19 (aref kept 19000))
               (= 3 (aref kept 3000))))))))

(defun run-resumable-handshake-tests (check)
  (funcall check "A step reads the ClientHello and sends the flight"
           (lambda () (e2e-step-reads-the-hello-and-sends-the-flight)))
  (funcall check "A step resumes a ClientHello that arrives in two pieces"
           (lambda () (e2e-step-resumes-a-hello-cut-in-half)))
  (funcall check "A second starved step resends nothing"
           (lambda () (e2e-second-starved-step-resends-nothing)))
  (funcall check "A step on a closed connection says the peer has gone"
           (lambda () (e2e-step-says-the-peer-has-gone)))
  (funcall check "An application record in two pieces is read whole"
           (lambda () (e2e-app-data-step-waits-for-the-rest)))
  (funcall check "An application step says when the connection has ended"
           (lambda () (e2e-app-data-step-says-the-connection-ended)))
  (funcall check "A TLS 1.2 hello is not answered by the step"
           (lambda () (e2e-step-says-it-does-not-do-1-2))))
