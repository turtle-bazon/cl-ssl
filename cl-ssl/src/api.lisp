(in-package #:cl-ssl)

;;; api.lisp -- Unified CL-SSL API documentation and shared definitions
;;;
;;; This file documents the unified API that both backends must implement.
;;; It also defines the feature-conditional *SSL-BACKEND* variable and the
;;; WITH-SSL-BACKEND macro mirroring cl-pnet's WITH-BACKEND.
;;;
;;; Backend selection:
;;;   (pushnew :ssl-backend-ffi *features*)  ; before (ql:quickload "cl-ssl")
;;;   -> uses cl-ssl-ffi (OpenSSL)
;;;   default (no feature) -> uses cl-ssl-lisp (pure CL, ironclad)
;;;
;;; Unified API surface:
;;;
;;;  Context:
;;;    (make-tls-context &key certificate private-key protocols min-version max-version cipher-suites
;;;                          alpn-protocols hostname verify-mode
;;;                          ca-certificates ca-file ca-path session-cache method)
;;;      certificate/private-key may be pathnames or NIL. ca-certificates is a
;;;      cl-ssl.x509 ca-store or pathname; ca-file/ca-path are OpenSSL-style
;;;      paths accepted by the FFI backend for compatibility.
;;;    (make-default-context) -> tls-context with sane defaults
;;;    (tls-context-load-certificate ctx path) -> ctx
;;;    (tls-context-load-private-key ctx path) -> ctx
;;;    (tls-context-load-ca-certificates ctx path) -> ctx
;;;    (tls-context-set-verify-mode ctx mode) ; :none :peer :fail-if-no-peer-cert
;;;    (tls-context-set-hostname ctx hostname)
;;;    (tls-context-set-alpn ctx protocols) ; list of strings
;;;    Accessors (generic, work for both backends):
;;;      tls-context-certificate, tls-context-private-key,
;;;      tls-context-protocols, tls-context-cipher-suites,
;;;      tls-context-alpn-protocols, tls-context-negotiated-alpn,
;;;      tls-context-verify-mode, tls-context-ca-certificates,
;;;      tls-context-hostname, tls-context-session-cache
;;;    (tls-context-p obj) predicate
;;;
;;;  Handshake / record layer:
;;;    (tls-handshake ctx stream &optional (role :server)) -> ctx or error
;;;      stream is a binary Gray stream (e.g., cl-pnet:fd-stream or in-memory
;;;      duplex). role is :client or :server.
;;;    (tls-close ctx) -> nil
;;;    (tls-get-alpn ctx) -> string or nil
;;;    (tls-negotiated-version ctx) -> keyword :tls-1.2 etc or integer
;;;    (tls-negotiated-cipher-suite ctx) -> integer suite id
;;;    (tls-send-application-data ctx data &key start end) -> bytes sent
;;;    (tls-receive-application-data ctx &optional max-size) -> (vector (unsigned-byte 8)) or nil on EOF
;;;    (tls-encrypt ctx data &key start end) low-level alias for send
;;;    (tls-decrypt ctx record) low-level alias for receive
;;;
;;;  Streams (Gray streams over TLS):
;;;    (make-tls-stream ctx) -> tls-stream (lisp) or ssl-stream (ffi) wrapped
;;;    (with-tls-stream (var ctx) &body body)
;;;
;;;  Backend introspection:
;;;    *SSL-BACKEND* -> :lisp or :ffi
;;;    (with-ssl-backend (:lisp|:ffi) &body body) ; dynamic bind for tests
;;;
;;; Notes on unification:
;;;  - cl-ssl-lisp's low-level crypto (cl-ssl.crypto, cl-ssl.x509, cl-ssl.handshake)
;;;    remains accessible via those packages regardless of backend; the unified
;;;    package only wraps the high-level context/handshake/stream API.
;;;  - cl-ssl-ffi's native API (cl-ssl-ffi:make-ssl-context, ssl-connection, etc.)
;;;    remains accessible via :cl-ssl-ffi when the ffi backend is selected.
;;;  - Direct slot access via cl-ssl::tls-context-* is deprecated; use the
;;;    exported accessors (setf-able) instead.

;; -- Backend variable (feature-conditional value)
#+ssl-backend-ffi
(defvar *ssl-backend* :ffi
  "Current TLS backend. :ffi when feature :ssl-backend-ffi is set.")
#-ssl-backend-ffi
(defvar *ssl-backend* :lisp
  "Current TLS backend. :lisp when feature :ssl-backend-ffi is absent.")

(defmacro with-ssl-backend ((backend) &body body)
  "Temporarily bind *SSL-BACKEND* for tests. BACKEND is :lisp or :ffi."
  `(let ((*ssl-backend* ,backend)) ,@body))

;; -- Unified error conditions
;; tls-error may already be defined by cl-ssl-lisp (the lisp backend) during
;; its load; reuse it rather than redefining, so the lisp backend's
;; tls-need-more-input / tls-peer-closed (subtypes of tls-error) stay in
;; the same class hierarchy.
(unless (find-class 'tls-error nil)
  (define-condition tls-error (error)
    ((message :initarg :message :reader tls-error-message :initform nil))
    (:report (lambda (c s) (format s "TLS error: ~A" (tls-error-message c))))))

(define-condition tls-handshake-error (tls-error) ())
(define-condition tls-io-error (tls-error) ())
(define-condition tls-certificate-error (tls-error) ())

;; -- Cipher suite table (integer ID <-> OpenSSL name)
;; Integer IDs are the IANA code points used by cl-ssl-lisp.
(defparameter *cipher-suite-table*
  '((#x002F "AES128-SHA" "TLS_RSA_WITH_AES_128_CBC_SHA")
    (#x0035 "AES256-SHA" "TLS_RSA_WITH_AES_256_CBC_SHA")
    (#x003C "AES128-SHA256" "TLS_RSA_WITH_AES_128_CBC_SHA256")
    (#x009C "AES128-GCM-SHA256" "TLS_RSA_WITH_AES_128_GCM_SHA256")
    (#x009D "AES256-GCM-SHA384" "TLS_RSA_WITH_AES_256_GCM_SHA384")
    (#xC013 "ECDHE-RSA-AES128-SHA" "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
    (#xC014 "ECDHE-RSA-AES256-SHA" "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA")
    (#xC027 "ECDHE-RSA-AES128-SHA256" "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256")
    (#xC028 "ECDHE-RSA-AES256-SHA384" "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384")
    (#xC02F "ECDHE-RSA-AES128-GCM-SHA256" "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    (#xC030 "ECDHE-RSA-AES256-GCM-SHA384" "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
    (#xC02B "ECDHE-ECDSA-AES128-GCM-SHA256" "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
    (#xC02C "ECDHE-ECDSA-AES256-GCM-SHA384" "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
    (#x1301 "TLS_AES_128_GCM_SHA256")
    (#x1302 "TLS_AES_256_GCM_SHA384")
    (#x1303 "TLS_CHACHA20_POLY1305_SHA256")
    (#x1304 "TLS_AES_128_CCM_SHA256")
    (#x1305 "TLS_AES_128_CCM_8_SHA256"))
  "Mapping from integer suite ID to list of OpenSSL name variants.")

(defun cipher-suite-name (id)
  "Return primary OpenSSL name for integer suite ID, or NIL."
  (second (assoc id *cipher-suite-table*)))

(defun cipher-suite-id (name)
  "Return integer ID for OpenSSL cipher name, or NIL."
  (loop for (id . names) in *cipher-suite-table*
        when (member name names :test #'string-equal)
          return id))

(defun cipher-suites->openssl-string (ids)
  "Convert list of integer suite IDs to OpenSSL cipher string (colon-separated)."
  (when ids
    (format nil "~{~A~^:~}" (mapcar (lambda (id) (or (cipher-suite-name id) (format nil "~X" id))) ids))))

;; -- Protocol helpers
(defun protocols->min-max-version (protocols)
  "Convert list of keywords (:tls-1.0 ...) to (values min-version max-version) as in ffi constants."
  (let ((versions (mapcar (lambda (p)
                            (case p
                              (:tls-1.0 #x0301) (:tls-1.1 #x0302)
                              (:tls-1.2 #x0303) (:tls-1.3 #x0304)
                              (:ssl-3.0 #x0300) (t #x0303)))
                          protocols)))
    (values (reduce #'min versions) (reduce #'max versions))))

(defun versions->protocols (min max)
  "Convert min/max version integers to list of keyword protocols."
  (loop for (kw ver) in '((:tls-1.0 #x0301) (:tls-1.1 #x0302) (:tls-1.2 #x0303) (:tls-1.3 #x0304))
        when (and (>= ver min) (<= ver max))
          collect kw))

;; -- Ensure unified constants are present for ffi (when handshake not loaded)
#+ssl-backend-ffi
(progn
  (unless (boundp '+tls-version-1-0+) (defconstant +tls-version-1-0+ #x0301))
  (unless (boundp '+tls-version-1-1+) (defconstant +tls-version-1-1+ #x0302))
  (unless (boundp '+tls-version-1-2+) (defconstant +tls-version-1-2+ #x0303))
  (unless (boundp '+tls-version-1-3+) (defconstant +tls-version-1-3+ #x0304))
  (unless (boundp '+tls-rsa-with-aes-128-cbc-sha+) (defconstant +tls-rsa-with-aes-128-cbc-sha+ #x002F))
  (unless (boundp '+tls-rsa-with-aes-256-cbc-sha+) (defconstant +tls-rsa-with-aes-256-cbc-sha+ #x0035))
  (unless (boundp '+tls-ecdhe-rsa-with-aes-128-gcm-sha256+) (defconstant +tls-ecdhe-rsa-with-aes-128-gcm-sha256+ #xC02F))
  (unless (boundp '+tls-ecdhe-rsa-with-aes-256-gcm-sha384+) (defconstant +tls-ecdhe-rsa-with-aes-256-gcm-sha384+ #xC030))
  (unless (boundp '+tls13-aes-128-gcm-sha256+) (defconstant +tls13-aes-128-gcm-sha256+ #x1301))
  (unless (boundp '+tls13-aes-256-gcm-sha384+) (defconstant +tls13-aes-256-gcm-sha384+ #x1302))
  (unless (boundp '+tls13-chacha20-poly1305-sha256+) (defconstant +tls13-chacha20-poly1305-sha256+ #x1303)))

;; Export new symbols for lisp backend (cl-ssl-lisp's package already exists)
(eval-when (:compile-toplevel :load-toplevel :execute)
  (export '(tls-error tls-error-message tls-handshake-error tls-io-error tls-certificate-error
            cipher-suite-name cipher-suite-id cipher-suites->openssl-string
            protocols->min-max-version versions->protocols)
          :cl-ssl))
