(in-package #:cl-ssl)

;;; backend-ffi.lisp -- OpenSSL backend (cl-ssl-ffi) for unified cl-ssl

(defstruct (tls-context (:constructor %make-tls-context-ffi)
                        (:conc-name tls-context-))
  certificate
  private-key
  private-key-plist
  protocols
  cipher-suites
  alpn-protocols
  negotiated-alpn
  verify-mode
  ca-certificates
  ca-file
  ca-path
  hostname
  session-cache
  ffi-ctx
  ffi-conn
  stream
  negotiated-version
  negotiated-cipher)

(defun make-default-context ()
  (%make-tls-context-ffi
   :protocols (quote (:tls-1.0 :tls-1.1 :tls-1.2 :tls-1.3))
   :cipher-suites (list #x1301 #x1302 #x1303)
   :verify-mode :none
   :session-cache (make-hash-table :test (quote equal))))

(defun make-tls-context (&key certificate private-key
                              (protocols (quote (:tls-1.2 :tls-1.3)))
                              cipher-suites alpn-protocols hostname
                              verify-mode ca-certificates ca-file ca-path
                              session-cache method)
  (declare (ignore method))
  (let ((ctx (%make-tls-context-ffi
              :protocols (copy-list protocols)
              :cipher-suites (when cipher-suites (copy-list cipher-suites))
              :alpn-protocols (when alpn-protocols (copy-list alpn-protocols))
              :hostname hostname
              :verify-mode (or verify-mode :none)
              :ca-certificates ca-certificates
              :ca-file ca-file
              :ca-path ca-path
              :session-cache (or session-cache (make-hash-table :test (quote equal))))))
    (when certificate (tls-context-load-certificate ctx certificate))
    (when private-key (tls-context-load-private-key ctx private-key))
    (when ca-certificates (tls-context-load-ca-certificates ctx ca-certificates))
    ctx))

(defun %ffi-verify-mode (mode)
  (case mode
    (:none cl-ssl-ffi:+verify-none+)
    (:peer cl-ssl-ffi:+verify-peer+)
    (:fail-if-no-peer-cert (logior cl-ssl-ffi:+verify-peer+ cl-ssl-ffi:+verify-fail-if-no-peer-cert+))
    (otherwise cl-ssl-ffi:+verify-none+)))

(defun %ensure-ffi-ctx (ctx &key (method :client))
  (unless (tls-context-ffi-ctx ctx)
    (let* ((verify (%ffi-verify-mode (tls-context-verify-mode ctx)))
           (ca-file (or (tls-context-ca-file ctx)
                        (when (and (tls-context-ca-certificates ctx)
                                   (stringp (tls-context-ca-certificates ctx)))
                          (namestring (tls-context-ca-certificates ctx)))))
           (ca-path (tls-context-ca-path ctx))
           (ffi-ctx (cl-ssl-ffi:make-ssl-context
                     :method method
                     :verify-mode verify
                     :alpn-protocols (tls-context-alpn-protocols ctx)
                     :ca-file ca-file
                     :ca-path ca-path)))
      (setf (tls-context-ffi-ctx ctx) ffi-ctx)
      ;; Apply stored cert/key if they were set before ffi-ctx creation
      (when (tls-context-certificate ctx)
        (ignore-errors
          (cl-ssl-ffi:context-set-certificate-file ffi-ctx (namestring (tls-context-certificate ctx)))))
      (when (tls-context-private-key ctx)
        (ignore-errors
          (cl-ssl-ffi:context-set-private-key-file ffi-ctx (namestring (tls-context-private-key ctx)))))
      ;; Apply protocol bounds
      (when (tls-context-protocols ctx)
        (multiple-value-bind (min max) (protocols->min-max-version (tls-context-protocols ctx))
          (ignore-errors (cl-ssl-ffi:context-set-min-version ffi-ctx min))
          (ignore-errors (cl-ssl-ffi:context-set-max-version ffi-ctx max))))
      ;; Apply cipher suites (best effort; ffi may not expose setter for TLS1.3 ciphersuites)
      (when (tls-context-cipher-suites ctx)
        (let ((str (cipher-suites->openssl-string (tls-context-cipher-suites ctx))))
          (when str
            ;; Try generic cipher list setter if available; ignore errors
            (ignore-errors
              (let ((fn (find-symbol "SSL_CTX_SET_CIPHER_LIST" :cl-ssl-ffi)))
                (when fn (funcall fn (cl-ssl-ffi:ssl-context-pointer ffi-ctx) str)))))))
      ffi-ctx))
  (tls-context-ffi-ctx ctx))

(defun tls-context-load-certificate (ctx cert-path)
  (let ((path (namestring cert-path)))
    (setf (tls-context-certificate ctx) path)
    (when (tls-context-ffi-ctx ctx)
      (cl-ssl-ffi:context-set-certificate-file (tls-context-ffi-ctx ctx) path))
    ctx))

(defun tls-context-load-private-key (ctx key-path)
  (let ((path (namestring key-path)))
    (setf (tls-context-private-key ctx) path)
    (when (tls-context-ffi-ctx ctx)
      (cl-ssl-ffi:context-set-private-key-file (tls-context-ffi-ctx ctx) path))
    ctx))

(defun tls-context-load-ca-certificates (ctx path)
  (let ((namestr (namestring path)))
    (setf (tls-context-ca-certificates ctx) namestr)
    (setf (tls-context-ca-file ctx) namestr)
    (when (tls-context-ffi-ctx ctx)
      (cl-ssl-ffi:context-load-verify-locations (tls-context-ffi-ctx ctx) namestr nil))
    ctx))

(defun tls-context-set-verify-mode (ctx mode)
  (setf (tls-context-verify-mode ctx) mode)
  (when (tls-context-ffi-ctx ctx)
    (cl-ssl-ffi:context-set-verify-mode (tls-context-ffi-ctx ctx) (%ffi-verify-mode mode)))
  ctx)

(defun tls-context-set-hostname (ctx hostname)
  (setf (tls-context-hostname ctx) hostname)
  ctx)

(defun tls-context-set-alpn (ctx protocols)
  (setf (tls-context-alpn-protocols ctx) protocols)
  (when (tls-context-ffi-ctx ctx)
    (cl-ssl-ffi:context-set-alpn-protocols (tls-context-ffi-ctx ctx) protocols))
  ctx)

(defun %fd-from-stream (stream)
  (ignore-errors
    (let ((pkg (find-package :cl-pnet)))
      (when pkg
        (let* ((sym (find-symbol "FD-STREAM" pkg))
               (cls (and sym (find-class sym nil)))
               (slot (find-symbol "FD" pkg))
               (acc (find-symbol "FD-STREAM-FD" pkg)))
          (cond
            ((and cls (typep stream cls) slot) (slot-value stream slot))
            ((and acc (fboundp acc) cls (typep stream cls)) (funcall acc stream))
            (t nil)))))))

(defun tls-handshake (ctx stream &optional (role :server))
  (setf (tls-context-stream ctx) stream)
  (let* ((method (if (eq role :server) :server :client))
         (ffi-ctx (%ensure-ffi-ctx ctx :method method))
         (conn (cl-ssl-ffi:make-ssl-connection ffi-ctx)))
    (setf (tls-context-ffi-conn ctx) conn)
    (let ((fd (%fd-from-stream stream)))
      (if (and fd (integerp fd) (>= fd 0))
          (cl-ssl-ffi:ssl-set-fd conn fd)
          (let ((rbio (cl-ssl-ffi:bio-new stream (function cl-ssl-ffi::lisp-bio-read) (function cl-ssl-ffi::lisp-bio-write)))
                (wbio (cl-ssl-ffi:bio-new stream (function cl-ssl-ffi::lisp-bio-read) (function cl-ssl-ffi::lisp-bio-write))))
            (cl-ssl-ffi::ssl-set-bio conn rbio wbio))))
    (handler-case
        (ecase role
          (:client (cl-ssl-ffi:ssl-connect conn))
          (:server (cl-ssl-ffi:ssl-accept conn)))
      (cl-ssl-ffi:ssl-error (e)
        (error 'tls-handshake-error :message (format nil "~A" e)))
      (error (e)
        (error 'tls-handshake-error :message (format nil "~A" e))))
    (setf (tls-context-negotiated-alpn ctx) (cl-ssl-ffi:ssl-get-alpn-selected conn))
    (setf (tls-context-negotiated-version ctx)
          (let ((v (cl-ssl-ffi:ssl-get-version conn)))
            (cond ((search "1.3" v) :tls-1.3)
                  ((search "1.2" v) :tls-1.2)
                  ((search "1.1" v) :tls-1.1)
                  ((search "1.0" v) :tls-1.0)
                  (t v))))
    (let ((cipher-str (cl-ssl-ffi:ssl-get-cipher conn)))
      (setf (tls-context-negotiated-cipher ctx)
            (or (cipher-suite-id cipher-str) cipher-str)))
    ctx))

(defun tls-close (ctx)
  (when (and ctx (tls-context-ffi-conn ctx))
    (ignore-errors (cl-ssl-ffi:ssl-shutdown (tls-context-ffi-conn ctx)))
    (ignore-errors (cl-ssl-ffi:free-ssl-connection (tls-context-ffi-conn ctx)))
    (setf (tls-context-ffi-conn ctx) nil))
  (when (and ctx (tls-context-stream ctx))
    (ignore-errors (close (tls-context-stream ctx))))
  nil)

(defun tls-get-alpn (ctx)
  (or (tls-context-negotiated-alpn ctx)
      (when (tls-context-ffi-conn ctx)
        (cl-ssl-ffi:ssl-get-alpn-selected (tls-context-ffi-conn ctx)))))

(defun tls-negotiated-version (ctx)
  (or (tls-context-negotiated-version ctx) :tls-1.2))

(defun tls-negotiated-cipher-suite (ctx)
  (let ((v (tls-context-negotiated-cipher ctx)))
    (cond ((integerp v) v)
          ((stringp v) (or (cipher-suite-id v) 0))
          (t 0))))

(defun tls-send-application-data (ctx data &key (start 0) (end (length data)))
  (let ((conn (tls-context-ffi-conn ctx)))
    (unless conn (error 'tls-io-error :message "TLS not handshaked"))
    (let ((len (- end start)))
      (cffi:with-foreign-object (buf :unsigned-char len)
        (dotimes (i len)
          (setf (cffi:mem-aref buf :unsigned-char i) (aref data (+ start i))))
        (handler-case (cl-ssl-ffi:ssl-write conn buf len)
          (cl-ssl-ffi:ssl-error (e) (error 'tls-io-error :message (format nil "~A" e)))
          (error (e) (error 'tls-io-error :message (format nil "~A" e))))))))

(defun tls-receive-application-data (ctx &optional (max-size 16384))
  (let ((conn (tls-context-ffi-conn ctx)))
    (unless conn (return-from tls-receive-application-data nil))
    (cffi:with-foreign-object (buf :unsigned-char max-size)
      (handler-case
          (let ((n (cl-ssl-ffi:ssl-read conn buf max-size)))
            (cond
              ((and n (plusp n))
               (let ((out (make-array n :element-type (quote (unsigned-byte 8)))))
                 (dotimes (i n) (setf (aref out i) (cffi:mem-aref buf :unsigned-char i)))
                 out))
              (t nil)))
        (cl-ssl-ffi:ssl-error (e) (error 'tls-io-error :message (format nil "~A" e)))
        (error (e) nil)))))

(defun tls-encrypt (ctx data &key (start 0) (end (length data)))
  (tls-send-application-data ctx data :start start :end end))

(defun tls-decrypt (ctx record)
  (declare (ignore record))
  (tls-receive-application-data ctx))

(defclass tls-stream (trivial-gray-streams:fundamental-binary-input-stream
                      trivial-gray-streams:fundamental-binary-output-stream)
  ((context :initarg :context :reader tls-stream-context)
   (closed-p :initform nil)))

(defun make-tls-stream (ctx)
  (make-instance (quote tls-stream) :context ctx))

(defmacro with-tls-stream ((var ctx) &body body)
  (let ((v var))
    (list (quote let) (list (list v (list (quote make-tls-stream) ctx)))
          (list* (quote unwind-protect) (cons (quote progn) body)
                 (list (list (quote when) (list (quote open-stream-p) v) (list (quote close) v)))))))

(defmethod trivial-gray-streams:stream-write-sequence ((stream tls-stream) seq start end &key)
  (tls-send-application-data (tls-stream-context stream) seq :start (or start 0) :end (or end (length seq)))
  seq)

(defmethod trivial-gray-streams:stream-read-sequence ((stream tls-stream) seq start end &key)
  (let ((data (tls-receive-application-data (tls-stream-context stream) (- (or end (length seq)) (or start 0)))))
    (if data
        (progn (replace seq data :start1 (or start 0)) (length data))
        0)))

(defmethod close ((stream tls-stream) &key abort)
  (declare (ignore abort))
  (unless (slot-value stream (quote closed-p))
    (setf (slot-value stream (quote closed-p)) t)
    (tls-close (tls-stream-context stream)))
  t)
