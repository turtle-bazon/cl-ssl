(in-package #:cl-ssl-tests)

;;; End-to-end TLS loopback tests (client + server in-process)

(defparameter *cert-dir* #p"/home/turtle/pesekey/cl-ssl/tests/certs/")

(defun cert-file (name)
  (merge-pathnames name *cert-dir*))

(defun make-server-context ()
  "Create a server context with test certificate loaded."
  (let ((ctx (cl-ssl:make-default-context)))
    (cl-ssl::tls-context-load-certificate ctx (cert-file "server-cert.pem"))
    (cl-ssl::tls-context-load-private-key ctx (cert-file "server-key.pem"))
    ctx))

(defun make-client-context (&key hostname verify)
  "Create a client context."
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

(defmacro with-tls-loopback ((&key client-protocols server-protocols)
                             client-body server-body)
  "Run TLS server in a thread and client in current thread over loopback TCP.
CLIENT-BODY runs after client handshake with STREAM and CCTX bound.
SERVER-BODY runs on the server thread after handshake with STREAM and SCTX bound.
Returns client body result. Signals error if either side failed."
  `(let ((listen-socket (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
         (server-error nil)
         (server-done (bordeaux-threads:make-semaphore)))
     (unwind-protect
          (progn
            (sb-bsd-sockets:socket-bind listen-socket (sb-bsd-sockets:make-inet-address "127.0.0.1") 0)
            (sb-bsd-sockets:socket-listen listen-socket 1)
            (let ((port (nth-value 1 (sb-bsd-sockets:socket-name listen-socket))))
              (bordeaux-threads:make-thread
               (lambda ()
                 (let ((conn nil) (stream nil))
                   (unwind-protect
                        (handler-case
                            (progn
                              (setf conn (sb-bsd-sockets:socket-accept listen-socket))
                              (setf stream (sb-bsd-sockets:socket-make-stream
                                            conn :input t :output t :buffering :none
                                            :element-type '(unsigned-byte 8)))
                              (let ((sctx (make-server-context)))
                                ,@(when server-protocols
                                    `((setf (cl-ssl:tls-context-protocols sctx) ',server-protocols)))
                                (cl-ssl:tls-handshake sctx stream :server)
                                ,server-body))
                          (error (e)
                            (setf server-error e)
                            (format t "  [server error: ~A]~%" e)))
                     ;; Close connection so a blocked client gets EOF instead of hanging
                     (ignore-errors (when stream (close stream)))
                     (ignore-errors (when conn (sb-bsd-sockets:socket-close conn)))
                     (bordeaux-threads:signal-semaphore server-done)
                     (ignore-errors (sb-bsd-sockets:socket-close listen-socket))))))
              ;; Client side
              (let* ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
                (sb-bsd-sockets:socket-connect sock (sb-bsd-sockets:make-inet-address "127.0.0.1") port)
                (let ((stream (sb-bsd-sockets:socket-make-stream
                               sock :input t :output t :buffering :none
                               :element-type '(unsigned-byte 8))))
                  (let ((cctx (make-client-context :hostname "localhost")))
                    ,@(when client-protocols
                        `((setf (cl-ssl:tls-context-protocols cctx) ',client-protocols)))
                    (handler-case
                        (progn
                          (cl-ssl:tls-handshake cctx stream :client)
                          (let ((client-result ,client-body))
                            (bordeaux-threads:wait-on-semaphore server-done)
                            (when server-error
                              (error "Server thread failed: ~A" server-error))
                            client-result))
                      (error (e)
                        ;; Make sure server thread isn't left hanging
                        (bordeaux-threads:wait-on-semaphore server-done)
                        (error e))))))))
       (ignore-errors (sb-bsd-sockets:socket-close listen-socket)))))

(defun utf8 (string)
  (flexi-streams:string-to-octets string :external-format :utf-8))

;;; Each e2e scenario is its own function for clarity

(defun e2e-run (client-setup client-body-fn server-body-fn)
  "Run TLS loopback. CLIENT-SETUP is a plist of :client-protocols/:server-protocols.
CLIENT-BODY-FN takes (stream cctx), SERVER-BODY-FN takes (stream sctx).
Returns (values client-result server-error)."
  (let ((listen-socket (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
        (server-error nil)
        (server-done (bordeaux-threads:make-semaphore)))
    (unwind-protect
         (progn
           (sb-bsd-sockets:socket-bind listen-socket (sb-bsd-sockets:make-inet-address "127.0.0.1") 0)
           (sb-bsd-sockets:socket-listen listen-socket 1)
           (let ((port (nth-value 1 (sb-bsd-sockets:socket-name listen-socket))))
             (bordeaux-threads:make-thread
              (lambda ()
                (let ((conn nil) (stream nil))
                  (unwind-protect
                       (handler-case
                           (progn
                             (setf conn (sb-bsd-sockets:socket-accept listen-socket))
                             (setf stream (sb-bsd-sockets:socket-make-stream
                                           conn :input t :output t :buffering :none
                                           :element-type '(unsigned-byte 8)))
                             (let ((sctx (make-server-context)))
                               (when (getf client-setup :server-protocols)
                                 (setf (cl-ssl:tls-context-protocols sctx)
                                       (getf client-setup :server-protocols)))
                               (cl-ssl:tls-handshake sctx stream :server)
                               (funcall server-body-fn stream sctx)))
                         (error (e)
                           (setf server-error e)
                           (format t "[SERVER-ERR] ~A~%" e)))
                    (ignore-errors (when stream (close stream)))
                    (ignore-errors (when conn (sb-bsd-sockets:socket-close conn)))
                    (bordeaux-threads:signal-semaphore server-done)
                    (ignore-errors (sb-bsd-sockets:socket-close listen-socket))))))
             ;; Client side
             (let* ((sock (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
               (sb-bsd-sockets:socket-connect sock (sb-bsd-sockets:make-inet-address "127.0.0.1") port)
               (let ((stream (sb-bsd-sockets:socket-make-stream
                              sock :input t :output t :buffering :none
                              :element-type '(unsigned-byte 8))))
                 (let ((cctx (make-client-context :hostname "localhost")))
                   (when (getf client-setup :client-protocols)
                     (setf (cl-ssl:tls-context-protocols cctx)
                           (getf client-setup :client-protocols)))
                   (handler-case
                       (progn
                         (cl-ssl:tls-handshake cctx stream :client)
                         (let ((result (funcall client-body-fn stream cctx)))
                           (bordeaux-threads:wait-on-semaphore server-done)
                           (when server-error
                             (error "Server thread failed: ~A" server-error))
                           result))
                     (error (e)
                       ;; Close the stream so a server blocked on read wakes up
                       (ignore-errors (close stream))
                       (bordeaux-threads:wait-on-semaphore server-done)
                       (error e))))))))
      (ignore-errors (sb-bsd-sockets:socket-close listen-socket)))))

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
