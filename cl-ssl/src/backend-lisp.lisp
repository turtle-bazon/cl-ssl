(in-package #:cl-ssl)

;;; backend-lisp.lisp -- Pure-CL backend (cl-ssl-lisp) for unified cl-ssl
;;; This file is only compiled when feature :ssl-backend-ffi is absent.
;;; It augments the existing CL-SSL package (defined by cl-ssl-lisp) with
;;; backend introspection and FFI-compat aliases so code written against
;;; the unified API works unchanged.

;; *ssl-backend* and with-ssl-backend already defined in api.lisp.

;; Ensure unified aliases exist for FFI compat names that some callers
;; might use. The pure-CL backend does not have cl-ssl-ffi symbols, but
;; we provide thin wrappers that signal a meaningful error if called.

(defun tls-context-load-ca-certificates (ctx path)
  "Unified alias for cl-ssl:tls-context-load-ca-certificates (pure CL)."
  (cl-ssl::tls-context-load-ca-certificates ctx path))

;; The following functions are already defined by cl-ssl-lisp with the
;; unified names, so no wrappers are needed:
;;  make-tls-context, make-default-context,
;;  tls-context-load-certificate, tls-context-load-private-key,
;;  tls-context-set-verify-mode, tls-context-set-hostname,
;;  tls-context-set-alpn, tls-handshake, tls-close, tls-get-alpn,
;;  tls-negotiated-version, tls-negotiated-cipher-suite,
;;  tls-send-application-data, tls-receive-application-data,
;;  tls-encrypt, tls-decrypt, make-tls-stream, with-tls-stream,
;; and the tls-context struct accessors.

;; Provide a unified predicate alias (cl-ssl-lisp defines tls-context as defstruct,
;; so its predicate is tls-context-p).
#+nil (defun tls-context-p (obj) (typep obj 'tls-context))

;; Export the backend symbol for introspection (already exported via packages.lisp
;; when ffi is not selected, but ensure it is).
(eval-when (:compile-toplevel :load-toplevel :execute)
  (export '*ssl-backend* :cl-ssl)
  (export 'with-ssl-backend :cl-ssl))
