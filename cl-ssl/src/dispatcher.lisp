(in-package #:cl-ssl)

;;; dispatcher.lisp -- common post-backend utilities
;;; Loaded after backend-* for both :lisp and :ffi.

(defun make-ca-store (&rest args)
  "Unified CA store constructor: delegates to cl-ssl.x509 when available,
otherwise returns a hash-table wrapper for ffi."
  (if (find-package :cl-ssl.x509)
      (apply (find-symbol "MAKE-CA-STORE" :cl-ssl.x509) args)
      (make-hash-table :test 'equal)))

(defun ssl-backend ()
  "Return current backend keyword :lisp or :ffi."
  *ssl-backend*)

;; Ensure unified errors are exported (api.lisp defines them, but for lisp
;; the package already existed before api.lisp added them).
(eval-when (:compile-toplevel :load-toplevel :execute)
  (dolist (sym '(ssl-backend *ssl-backend* with-ssl-backend
                 tls-error tls-handshake-error tls-io-error tls-certificate-error
                 cipher-suite-name cipher-suite-id))
    (when (find-symbol (symbol-name sym) :cl-ssl)
      (export sym :cl-ssl))))
