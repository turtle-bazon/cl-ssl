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
;;;    (make-tls-context &key certificate private-key protocols cipher-suites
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

#+ssl-backend-ffi
(progn
  (defvar *ssl-backend* :ffi
    "Current TLS backend. :ffi when feature :ssl-backend-ffi is set.")
  (defmacro with-ssl-backend ((backend) &body body)
    "Temporarily bind *SSL-BACKEND*. BACKEND must be :ffi (only :ffi is valid when compiled with :ssl-backend-ffi)."
    `(let ((*ssl-backend* ,backend))
       ,@body)))

#-ssl-backend-ffi
(progn
  (defvar *ssl-backend* :lisp
    "Current TLS backend. :lisp when feature :ssl-backend-ffi is absent.")
  (defmacro with-ssl-backend ((backend) &body body)
    "Temporarily bind *SSL-BACKEND*. BACKEND must be :lisp (only :lisp is valid when compiled without :ssl-backend-ffi)."
    `(let ((*ssl-backend* ,backend))
       ,@body)))
