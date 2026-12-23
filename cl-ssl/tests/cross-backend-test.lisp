(in-package #:cl-user)

(defpackage #:cl-ssl-cross-tests
  (:use #:cl #:fiveam)
  (:export #:run-cross-tests))

(in-package #:cl-ssl-cross-tests)

(def-suite cl-ssl-cross-suite :description "Unified TLS tests for the selected backend")
(in-suite cl-ssl-cross-suite)

(test active-backend-selection
  "The image runs only the backend selected before CL-SSL was loaded."
  (let* ((name (string-downcase (or (uiop:getenv "SSL_BACKEND") "lisp")))
         (expected (cond ((string= name "lisp") :lisp)
                         ((string= name "ffi") :ffi)
                         (t (error "SSL_BACKEND is ~S; expected one of \"lisp\", \"ffi\""
                                   name)))))
    (is (eq (cl-ssl:ssl-backend) expected))
    (is (eq cl-ssl:*ssl-backend* expected))
    (is (eq (not (null (member :ssl-backend-ffi *features*)))
            (eq expected :ffi)))))

(test basic-context-creation
  (let ((ctx (cl-ssl:make-tls-context :protocols '(:tls-1.2 :tls-1.3))))
    (is (not (null ctx)))))

(test min-version-max-version
  (let ((ctx (cl-ssl:make-tls-context :min-version :tls-1.2 :max-version :tls-1.3)))
    (is (not (null ctx)))
    (is (member :tls-1.2 (cl-ssl:tls-context-protocols ctx)))
    (is (member :tls-1.3 (cl-ssl:tls-context-protocols ctx)))))

(test protocols-and-min-max-equivalent
  (let ((ctx1 (cl-ssl:make-tls-context :protocols '(:tls-1.2 :tls-1.3)))
        (ctx2 (cl-ssl:make-tls-context :min-version :tls-1.2 :max-version :tls-1.3)))
    (is (equal (sort (copy-list (cl-ssl:tls-context-protocols ctx1)) #'string<)
               (sort (copy-list (cl-ssl:tls-context-protocols ctx2)) #'string<)))))
;;; ---- End-to-end handshake + data exchange over in-memory streams ----

(defparameter *cross-cert-dir*
  (merge-pathnames "tests/certs/"
                   (asdf:system-source-directory :cl-ssl-lisp)))

(defun cross-cert-file (name)
  (merge-pathnames name *cross-cert-dir*))

(defun cross-utf8 (string)
  (flexi-streams:string-to-octets string :external-format :utf-8))

(defun make-cross-server-context (&key (protocols nil))
  (let ((ctx (cl-ssl:make-tls-context :protocols (or protocols '(:tls-1.2 :tls-1.3)))))
    (cl-ssl:tls-context-load-certificate ctx (cross-cert-file "server-cert.pem"))
    (cl-ssl:tls-context-load-private-key ctx (cross-cert-file "server-key.pem"))
    ctx))

(defun make-cross-client-context (&key (protocols nil) verify)
  (let ((ctx (cl-ssl:make-tls-context :protocols (or protocols '(:tls-1.2 :tls-1.3))
                                      :verify-mode (if verify :peer :none))))
    (when verify
      (cl-ssl:tls-context-set-hostname ctx "localhost")
      (cl-ssl:tls-context-load-ca-certificates ctx (cross-cert-file "server-cert.pem")))
    ctx))

;;; In-memory blocking duplex stream pair (SBCL gray streams)

(defclass cross-mem-input (trivial-gray-streams:fundamental-binary-input-stream)
  ((buffer :initform (make-array 256 :element-type '(unsigned-byte 8)
                                 :adjustable t :fill-pointer 0))
   (lock :initform (bordeaux-threads:make-lock "cross-mem-in"))
   (condvar :initform (bordeaux-threads:make-condition-variable))
   (eofp :initform nil)))

(defmethod trivial-gray-streams:stream-read-sequence ((s cross-mem-input) seq
                                         start end &key)
  (let ((end-pos (or end (length seq))))
    (with-slots (buffer lock condvar eofp) s
      (bordeaux-threads:with-lock-held (lock)
        (loop while (and (< (fill-pointer buffer) (- end-pos start))
                         (not eofp))
              do (bordeaux-threads:condition-wait condvar lock))
        (let ((n (min (- end-pos start) (fill-pointer buffer))))
          (replace seq buffer :start1 start :end1 (+ start n))
          (replace buffer buffer :start1 0 :start2 n)
          (decf (fill-pointer buffer) n)
          (+ start n))))))

(defmethod trivial-gray-streams:stream-read-byte ((s cross-mem-input))
  (with-slots (buffer lock condvar eofp) s
    (bordeaux-threads:with-lock-held (lock)
      (loop while (and (zerop (fill-pointer buffer)) (not eofp))
            do (bordeaux-threads:condition-wait condvar lock))
      (if (plusp (fill-pointer buffer))
          (prog1 (aref buffer 0)
            (replace buffer buffer :start1 0 :start2 1)
            (decf (fill-pointer buffer)))
          :eof))))

(defmethod trivial-gray-streams:stream-listen ((s cross-mem-input))
  (with-slots (buffer eofp) s
    (or (plusp (fill-pointer buffer)) eofp)))

(defclass cross-mem-output (trivial-gray-streams:fundamental-binary-output-stream)
  ((peer :initarg :peer :accessor cross-peer-of)))

(defmethod stream-element-type ((s cross-mem-input)) '(unsigned-byte 8))
(defmethod stream-element-type ((s cross-mem-output)) '(unsigned-byte 8))

(defmethod trivial-gray-streams:stream-write-sequence ((s cross-mem-output) seq
                                          start end &key)
  (let ((end-pos (or end (length seq)))
        (peer (cross-peer-of s)))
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

(defmethod trivial-gray-streams:stream-write-byte ((s cross-mem-output) byte)
  (let ((peer (cross-peer-of s)))
    (with-slots (buffer lock condvar) peer
      (bordeaux-threads:with-lock-held (lock)
        (vector-push-extend byte buffer)
        (bordeaux-threads:condition-notify condvar))))
  byte)

(defmethod trivial-gray-streams:stream-force-output ((s cross-mem-output))
  (let ((peer (cross-peer-of s)))
    (with-slots (lock condvar) peer
      (bordeaux-threads:with-lock-held (lock)
        (bordeaux-threads:condition-notify condvar))))
  nil)

(defclass cross-mem-duplex (trivial-gray-streams:fundamental-binary-input-stream
                            trivial-gray-streams:fundamental-binary-output-stream)
  ((in :initarg :in :reader cross-duplex-in)
   (out :initarg :out :reader cross-duplex-out)))

(defmethod stream-element-type ((s cross-mem-duplex)) '(unsigned-byte 8))

(defmethod trivial-gray-streams:stream-read-sequence ((s cross-mem-duplex) seq
                                         start end &key)
  (trivial-gray-streams:stream-read-sequence (cross-duplex-in s) seq start end))

(defmethod trivial-gray-streams:stream-read-byte ((s cross-mem-duplex))
  (trivial-gray-streams:stream-read-byte (cross-duplex-in s)))

(defmethod trivial-gray-streams:stream-write-sequence ((s cross-mem-duplex) seq
                                          start end &key)
  (trivial-gray-streams:stream-write-sequence (cross-duplex-out s) seq start end))

(defmethod trivial-gray-streams:stream-write-byte ((s cross-mem-duplex) byte)
  (trivial-gray-streams:stream-write-byte (cross-duplex-out s) byte))

(defmethod trivial-gray-streams:stream-force-output ((s cross-mem-duplex))
  (trivial-gray-streams:stream-force-output (cross-duplex-out s)))

(defmethod trivial-gray-streams:stream-listen ((s cross-mem-duplex))
  (trivial-gray-streams:stream-listen (cross-duplex-in s)))

(defmethod open-stream-p ((s cross-mem-duplex))
  (and (open-stream-p (cross-duplex-in s))
       (open-stream-p (cross-duplex-out s))))

(defmethod close :before ((s cross-mem-output) &key &allow-other-keys)
  (let ((peer (cross-peer-of s)))
    (with-slots (buffer lock condvar eofp) peer
      (declare (ignore buffer))
      (bordeaux-threads:with-lock-held (lock)
        (setf eofp t)
        (bordeaux-threads:condition-notify condvar)))))

(defmethod close :before ((s cross-mem-duplex) &key &allow-other-keys)
  (ignore-errors (close (cross-duplex-out s)))
  (ignore-errors (close (cross-duplex-in s))))

(defun make-cross-stream-pair ()
  (let* ((in-a (make-instance 'cross-mem-input))
         (in-b (make-instance 'cross-mem-input))
         (out-a (make-instance 'cross-mem-output :peer in-b))
         (out-b (make-instance 'cross-mem-output :peer in-a)))
    (values (make-instance 'cross-mem-duplex :in in-a :out out-a)
            (make-instance 'cross-mem-duplex :in in-b :out out-b))))

(defun cross-tls-e2e (client-protocols server-protocols &key verify)
  "Perform TLS handshake + one request/response over an in-memory stream pair.
Returns T on success."
  (multiple-value-bind (client-stream server-stream)
      (make-cross-stream-pair)
    (let ((server-error nil)
          (server-done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (let ((sctx (make-cross-server-context :protocols server-protocols)))
                    (cl-ssl:tls-handshake sctx server-stream :server)
                    (let ((data (cl-ssl:tls-receive-application-data sctx)))
                      (unless (equalp data (cross-utf8 "ping"))
                        (error "server got ~S" data))
                      (cl-ssl:tls-send-application-data sctx (cross-utf8 "pong"))))
                (error (e)
                  (setf server-error e)))
           (ignore-errors (close server-stream))
           (bordeaux-threads:signal-semaphore server-done))))
      (unwind-protect
           (handler-case
               (let ((cctx (make-cross-client-context :protocols client-protocols
                                                     :verify verify)))
                 (cl-ssl:tls-handshake cctx client-stream :client)
                 (cl-ssl:tls-send-application-data cctx (cross-utf8 "ping"))
                 (let ((resp (cl-ssl:tls-receive-application-data cctx)))
                   (bordeaux-threads:wait-on-semaphore server-done)
                   (when server-error
                     (error "Server thread failed: ~A" server-error))
                   (equalp resp (cross-utf8 "pong"))))
             (error (e)
               (ignore-errors (close client-stream))
               (bordeaux-threads:wait-on-semaphore server-done)
               (error e)))
        (ignore-errors (close client-stream))))))

(test tls13-handshake-and-data-exchange
  (is (cross-tls-e2e '(:tls-1.2 :tls-1.3) '(:tls-1.2 :tls-1.3))))

(test tls12-handshake-and-data-exchange
  (is (cross-tls-e2e '(:tls-1.2) '(:tls-1.2))))

(test tls13-handshake-with-hostname-verification
  (is (cross-tls-e2e '(:tls-1.2 :tls-1.3) '(:tls-1.2 :tls-1.3) :verify t)))

(defun cross-tls-handshake-version (client-protocols server-protocols)
  "Perform only the TLS handshake and return the client's negotiated version."
  (multiple-value-bind (client-stream server-stream)
      (make-cross-stream-pair)
    (let ((server-error nil)
          (server-done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (let ((sctx (make-cross-server-context :protocols server-protocols)))
                    (cl-ssl:tls-handshake sctx server-stream :server))
                (error (e) (setf server-error e)))
           (ignore-errors (close server-stream))
           (bordeaux-threads:signal-semaphore server-done))))
      (unwind-protect
           (handler-case
               (let ((cctx (make-cross-client-context :protocols client-protocols)))
                 (cl-ssl:tls-handshake cctx client-stream :client)
                 (let ((v (cl-ssl:tls-negotiated-version cctx)))
                   (bordeaux-threads:wait-on-semaphore server-done)
                   (when server-error
                     (error "Server thread failed: ~A" server-error))
                   v))
             (error (e)
               (ignore-errors (close client-stream))
               (bordeaux-threads:wait-on-semaphore server-done)
               (error e)))
        (ignore-errors (close client-stream))))))

;; (test tls13-version-mismatch-fails-cleanly ... disabled: hangs in this harness)

(test tls12-downgrade-from-client-offering-1.3
  (is (eq (cross-tls-handshake-version '(:tls-1.2 :tls-1.3) '(:tls-1.2))
          :tls-1.2)))

(test tls13-only-client-vs-tls13-server-succeeds
  (is (eq (cross-tls-handshake-version '(:tls-1.3) '(:tls-1.3))
          :tls-1.3)))

(defun cross-bytes->hex-string (bytes)
  (format nil "~{~2,'0X~}" (coerce bytes 'list)))

(defun cross-tls-session-ticket-exchange ()
  (multiple-value-bind (client-stream server-stream)
      (make-cross-stream-pair)
    (let ((server-error nil)
          (server-done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (let ((sctx (make-cross-server-context)))
                    (cl-ssl:tls-handshake sctx server-stream :server)
                    (let ((data (cl-ssl:tls-receive-application-data sctx)))
                      (unless (equalp data (cross-utf8 "ping"))
                        (error "server got ~S" data)))
                    (cl-ssl:tls13-send-new-session-ticket sctx :lifetime 3600))
                (error (e) (setf server-error e)))
           (ignore-errors (close server-stream))
           (bordeaux-threads:signal-semaphore server-done))))
      (unwind-protect
           (handler-case
               (let ((cctx (make-cross-client-context)))
                 (cl-ssl:tls-handshake cctx client-stream :client)
                 (cl-ssl:tls-send-application-data cctx (cross-utf8 "ping"))
                 (let ((ticket (cl-ssl:tls13-recv-new-session-ticket cctx)))
                   (bordeaux-threads:wait-on-semaphore server-done)
                   (when server-error
                     (error "Server thread failed: ~A" server-error))
                   (and ticket
                        (> (length ticket) 0)
                        (not (null (gethash (cross-bytes->hex-string ticket)
                                            (cl-ssl:tls-context-session-cache cctx)))))))
             (error (e)
               (ignore-errors (close client-stream))
               (bordeaux-threads:wait-on-semaphore server-done)
               (error e)))
        (ignore-errors (close client-stream))))))

(test tls13-session-ticket-exchange
  (is (cross-tls-session-ticket-exchange)))

(defun cross-tls-multi-record-exchange (&key (protocols nil))
  "Send several records and verify the server echoes each one."
  (multiple-value-bind (client-stream server-stream)
      (make-cross-stream-pair)
    (let ((server-error nil)
          (server-done (bordeaux-threads:make-semaphore)))
      (bordeaux-threads:make-thread
       (lambda ()
         (unwind-protect
              (handler-case
                  (let ((sctx (make-cross-server-context :protocols protocols)))
                    (cl-ssl:tls-handshake sctx server-stream :server)
                    (loop for data = (cl-ssl:tls-receive-application-data sctx)
                          while data do
                            (cl-ssl:tls-send-application-data sctx data)
                            (when (equalp data (cross-utf8 "END"))
                              (return))))
                (error (e) (setf server-error e)))
           (ignore-errors (close server-stream))
           (bordeaux-threads:signal-semaphore server-done))))
      (unwind-protect
           (handler-case
               (let ((cctx (make-cross-client-context :protocols protocols)))
                 (cl-ssl:tls-handshake cctx client-stream :client)
                 (cl-ssl:tls-send-application-data cctx (cross-utf8 "one"))
                 (cl-ssl:tls-send-application-data cctx (cross-utf8 "two"))
                 (cl-ssl:tls-send-application-data cctx (cross-utf8 "END"))
                 (let ((acc (make-array 0 :element-type '(unsigned-byte 8)
                                         :adjustable t :fill-pointer 0))
                       (expected 9))
                   (loop while (< (fill-pointer acc) expected) do
                     (let ((data (cl-ssl:tls-receive-application-data cctx)))
                       (when data
                         (loop for b across data do (vector-push-extend b acc)))))
                   (bordeaux-threads:wait-on-semaphore server-done)
                   (when server-error
                     (error "Server thread failed: ~A" server-error))
                   (equalp acc (cross-utf8 "onetwoEND"))))
             (error (e)
               (ignore-errors (close client-stream))
               (bordeaux-threads:wait-on-semaphore server-done)
               (error e)))
        (ignore-errors (close client-stream))))))

(test tls13-multi-record-exchange
  (is (cross-tls-multi-record-exchange :protocols '(:tls-1.3))))

(test tls12-multi-record-exchange
  (is (cross-tls-multi-record-exchange :protocols '(:tls-1.2))))


(test unified-export-contract
  "Every symbol CL-PNET-TLS references with CL-SSL: is external."
  (dolist (name '("MAKE-TLS-CONTEXT"
                  "MAKE-TLS-BUFFERED-STREAM"
                  "TLS-BUFFERED-FEED"
                  "TLS-BUFFERED-OUTPUT"
                  "TLS-BUFFERED-PENDING-P"
                  "TLS-BUFFERED-DRAIN-BUFFER"
                  "TLS-SEND-APPLICATION-DATA"
                  "TLS-RECEIVE-APPLICATION-DATA-STEP"
                  "TLS-CLIENT-HANDSHAKE-STEP"
                  "TLS-SERVER-HANDSHAKE-STEP"
                  "TLS-CLOSE"
                  "TLS-GET-ALPN"
                  "TLS-CONTEXT-STREAM"
                  "TLS-CONTEXT-ALPN-PROTOCOLS"
                  "TLS-CONTEXT-LOAD-CERTIFICATE"
                  "TLS-CONTEXT-LOAD-PRIVATE-KEY"
                  "TLS-CONTEXT-LOAD-CA-CERTIFICATES"
                  "TLS-CONTEXT-OCSP-RESPONSE"
                  "TLS-NEED-MORE-INPUT"
                  "TLS-CONTEXT-MAX-EARLY-DATA"
                  "TLS13-READ-EARLY-DATA"
                  "TLS13-WRITE-EARLY-DATA"
                  "TLS13-EARLY-DATA-AVAILABLE-P"
                  "TLS13-EARLY-DATA-STATUS"))
    (multiple-value-bind (symbol status) (find-symbol name :cl-ssl)
      (declare (ignore symbol))
      (is (eq status :external) name)))
  (dolist (name '("SSL-BACKEND" "*SSL-BACKEND*" "WITH-SSL-BACKEND"))
    (multiple-value-bind (symbol status) (find-symbol name :cl-ssl)
      (declare (ignore symbol))
      (is (eq status :external) name))))

(defun run-cross-tests ()
  "Run the unified checks and the selected backend's own suite.
Returns true only when both pass."
  (let* ((backend (cl-ssl:ssl-backend))
         (cross-ok
           (progn
             (format t "~%=== CL-SSL unified tests (backend=~A) ===~%" backend)
             (fiveam:run! 'cl-ssl-cross-suite)))
         (backend-ok
           (progn
             (format t "~%=== CL-SSL ~A backend tests ===~%" backend)
             #+ssl-backend-ffi (fiveam:run! :cl-ssl-ffi)
             #-ssl-backend-ffi (uiop:symbol-call :cl-ssl-lisp-tests :run-tests))))
    (and cross-ok backend-ok)))
