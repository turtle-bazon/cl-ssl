;;;; test-init.lisp -- Tests for initialization and version detection
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi/test)
(in-suite :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; Version detection
;;; ---------------------------------------------------------------------------

(test version-detection
  "Test that OpenSSL version can be detected."
  (ensure-initialized)
  (let ((num (openssl-version-num)))
    (is (typep num 'integer))
    (is (>= num #x10002000) "OpenSSL version too old (< 1.0.2)")))

(test version-string
  "Test that version strings are returned."
  (ensure-initialized)
  (let ((str (openssl-version-string)))
    (is (typep str 'string))
    (is (plusp (length str)))))

(test version-text
  "Test that version text is returned."
  (ensure-initialized)
  (let ((txt (openssl-version-text)))
    (is (typep txt 'string))
    (is (plusp (length txt)))))

(test version-triple
  "Test that version triple is returned."
  (ensure-initialized)
  (multiple-value-bind (major minor patch)
      (openssl-version)
    (is (typep major '(integer 0 255)))
    (is (typep minor '(integer 0 255)))
    (is (typep patch '(integer 0 255)))))

;;; ---------------------------------------------------------------------------
;;; Initialization
;;; ---------------------------------------------------------------------------

(test initialization
  "Test that OpenSSL can be initialized."
  (ensure-initialized)
  (is (not (null *ssl-initialized-p*))))

(test initialization-idempotent
  "Test that initialization is idempotent."
  (let ((*ssl-initialized-p* nil))
    (ensure-initialized)
    (ensure-initialized)
    (is (not (null *ssl-initialized-p*)))))
