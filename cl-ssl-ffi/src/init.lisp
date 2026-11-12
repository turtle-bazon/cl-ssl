;;;; init.lisp -- OpenSSL initialization and version detection
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; Version detection
;;; ---------------------------------------------------------------------------

(defun openssl-version-num ()
  "Return the OpenSSL version number as a long integer.
Result is cached in *openssl-version-num* after first call."
  (unless *openssl-version-num*
    (setf *openssl-version-num* (raw-version-num)))
  *openssl-version-num*)

(defun openssl-version ()
  "Return a numeric version triple (major minor patch) from OpenSSL."
  (let ((num (openssl-version-num)))
    (values (ash (logand num #xff000000) -24)
            (ash (logand num #x00ff0000) -16)
            (ash (logand num #x0000ff00) -8))))

(defun openssl-version-string ()
  "Return the OpenSSL version string."
  (raw-version-string 0))

(defun openssl-version-text ()
  "Return the human-readable OpenSSL version text."
  (raw-version-string 1))

(defun ssl-version-supported-p ()
  "Return T if the loaded OpenSSL version is supported (>= 1.0.2)."
  (>= (openssl-version-num) #x10002000))

;;; ---------------------------------------------------------------------------
;;; Initialization
;;; ---------------------------------------------------------------------------

(defvar *ssl-initialized-p* nil
  "Whether OpenSSL has been initialized.")

(defun initialize-ssl ()
  "Initialize the OpenSSL library. Safe to call multiple times."
  (when *ssl-initialized-p*
    (return-from initialize-ssl))
  ;; Cache version number first (needed for API selection)
  (openssl-version-num)
  (if (>= *openssl-version-num* #x10100000)
      ;; OpenSSL 1.1.0+ -- use OPENSSL_init_ssl
      (let ((result (call-ssl-init-ssl)))
        (when (zerop result)
          (error 'ssl-initialization-error
                 :error-message "OPENSSL_init_ssl failed")))
      ;; OpenSSL < 1.1.0 -- manual initialization
      (progn
        (call-ssl-library-init)
        (call-ssl-load-error-strings)))
  (setq *ssl-initialized-p* t)
  (values))

(defvar *ssl-init-lock* (bordeaux-threads:make-lock "cl-ssl-ffi openssl init")
  "Several workers can reach their first TLS context at the same time.")

(defun ensure-initialized ()
  "Ensure OpenSSL is initialized. Initialize if not already done."
  (unless *ssl-initialized-p*
    (bordeaux-threads:with-lock-held (*ssl-init-lock*)
      (unless *ssl-initialized-p*
        (initialize-ssl))))
  (values))

;;; ---------------------------------------------------------------------------
;;; Method constructors
;;; ---------------------------------------------------------------------------

(defun tls-client-method ()
  "Return the TLS client method."
  (ensure-initialized)
  (call-tls-client-method))

(defun tls-server-method ()
  "Return the TLS server method."
  (ensure-initialized)
  (call-tls-server-method))

(defun tls-method ()
  "Return the generic TLS method."
  (ensure-initialized)
  (call-tls-method))
