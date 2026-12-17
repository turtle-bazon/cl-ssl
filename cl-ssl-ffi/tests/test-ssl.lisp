;;;; test-ssl.lisp -- Tests for SSL connections
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi/test)
(in-suite :cl-ssl-ffi)

;;; ---------------------------------------------------------------------------
;;; Connection creation
;;; ---------------------------------------------------------------------------

(test make-connection
  "Test creating an SSL connection."
  (with-ssl-context (ctx :method :client)
    (let ((conn (make-ssl-connection ctx)))
      (is (not (null conn)))
      (is (not (null-pointer-p (ssl-connection-pointer conn))))
      (is (eq ctx (ssl-connection-context conn)))
      (free-ssl-connection conn)
      (is (ssl-connection-freed-p conn)))))

(test with-connection-macro
  "Test the with-ssl-connection macro."
  (with-ssl-context (ctx :method :client)
    (with-ssl-connection (conn ctx)
      (is (not (null conn)))
      (is (not (ssl-connection-freed-p conn))))))

;;; ---------------------------------------------------------------------------
;;; Peer certificate
;;; ---------------------------------------------------------------------------

(test get-peer-certificate-no-peer
  "Test getting peer certificate with no peer."
  (with-ssl-context (ctx :method :client)
    (with-ssl-connection (conn ctx)
      (let ((cert (ssl-get-peer-certificate conn)))
        (is (null-pointer-p cert))))))

;;; ---------------------------------------------------------------------------
;;; Error handling
;;; ---------------------------------------------------------------------------

(test ssl-error-string
  "Test error string conversion."
  (is (stringp (ssl-get-error-string 0)))
  (is (stringp (ssl-get-error-string 2)))
  (is (stringp (ssl-get-error-string 999))))

;;; ---------------------------------------------------------------------------
;;; Random bytes
;;; ---------------------------------------------------------------------------

(test random-bytes
  "Test random byte generation."
  (let ((bytes (ssl-random-bytes 32)))
    (is (= 32 (length bytes)))
    (is (typep bytes '(vector (unsigned-byte 8))))))

(test random-bytes-unique
  "Test that random bytes are different between calls."
  (let ((a (ssl-random-bytes 32))
        (b (ssl-random-bytes 32)))
    (is (not (equalp a b)))))

;;; ---------------------------------------------------------------------------
;;; ALPN encoding
;;; ---------------------------------------------------------------------------

(test alpn-encoding
  "Test ALPN protocol encoding."
  (let ((encoded (cl-ssl-ffi::encode-alpn-protocols '("h2" "http/1.1"))))
    (is (typep encoded '(vector (unsigned-byte 8))))
    ;; h2 = length 2, then "h2"; http/1.1 = length 8, then "http/1.1".
    ;; There is no NUL terminator: a trailing zero would be an empty ALPN
    ;; protocol entry to OpenSSL.
    (is (= 12 (length encoded)))
    (is (= 2 (aref encoded 0)))     ; length of "h2"
    (is (= (char-code #\h) (aref encoded 1)))
    (is (= (char-code #\2) (aref encoded 2)))
    (is (= 8 (aref encoded 3)))     ; length of "http/1.1"
    (is (equalp encoded
                (make-array 12 :element-type '(unsigned-byte 8)
                            :initial-contents
                            '(2 104 50 8 104 116 116 112 47 49 46 49))))))
