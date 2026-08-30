(in-package #:cl-ssl)

;;; dispatcher.lisp -- common dispatcher utilities
;;; This file is loaded for both backends after the backend-specific file.

;; Re-export x509 helpers for convenience when using the unified package.
;; The actual x509 package is cl-ssl.x509 (pure CL) or via ca handling in ffi.
;; Provide a unified MAKE-CA-STORE that works for both backends.

(defun make-ca-store (&rest args)
  "Unified CA store constructor: delegates to cl-ssl.x509 when available,
otherwise returns a simple list wrapper for ffi."
  (if (find-package :cl-ssl.x509)
      (apply (find-symbol "MAKE-CA-STORE" :cl-ssl.x509) args)
      (make-hash-table :test 'equal)))

;; Unified version/cipher constants are already imported via packages.lisp
;; (handshake constants). Ensure they are accessible even when ffi backend
;; did not load cl-ssl.handshake.
#+ssl-backend-ffi
(progn
  ;; Define minimal constants for ffi mode if handshake package not loaded
  (unless (boundp '+tls-version-1-2+)
    (defconstant +tls-version-1-2+ #x0303))
  (unless (boundp '+tls-version-1-3+)
    (defconstant +tls-version-1-3+ #x0304)))

;; Provide a helper to query backend at runtime
(defun ssl-backend ()
  "Return current backend keyword :lisp or :ffi."
  *ssl-backend*)

;; Ensure with-ssl-backend is exported (already exported via packages.lisp
;; for ffi; for lisp it was exported in backend-lisp.lisp).
