(in-package #:cl-ssl)

;;; Unified error conditions. Defined here (in a package loaded before any
;;; backend) so both cl-ssl-lisp and cl-ssl-ffi can use them as superclasses.

(define-condition tls-error (error)
  ((message :initarg :message :reader tls-error-message :initform nil))
  (:report (lambda (c s) (format s "TLS error: ~A" (tls-error-message c)))))

(define-condition tls-handshake-error (tls-error) ())
(define-condition tls-io-error (tls-error) ())
(define-condition tls-certificate-error (tls-error) ())

;;; Buffered-stream conditions (used by the pure-CL backend; defined here so
;;; the FFI backend's SSL-ERROR can also be a subtype if desired).

(define-condition tls-need-more-input (tls-error)
  ((stream :initarg :stream :reader tls-need-more-input-stream))
  (:report (lambda (c s)
             (declare (ignore c))
             (format s "TLS: the peer has not sent the next record yet"))))

(define-condition tls-peer-closed (tls-error)
  ((what :initarg :what :reader tls-peer-closed-what))
  (:report (lambda (c s)
             (format s "Connection closed while reading ~A"
                     (tls-peer-closed-what c)))))

;;; ECH rejection.  A client that offered ECH must not silently continue with
;;; the outer ClientHello: RFC 9849 requires it to authenticate the public
;;; name and then abort with ech_required.  This condition carries what the
;;; caller needs to retry with a fresh configuration.
(define-condition tls-ech-rejected (tls-error)
  ((public-name :initarg :public-name :reader tls-ech-rejected-public-name
                :initform nil)
   (retry-configs :initarg :retry-configs
                  :reader tls-ech-rejected-retry-configs :initform nil))
  (:report (lambda (c s)
             (format s "Server rejected Encrypted Client Hello~@[ for ~A~]"
                     (tls-ech-rejected-public-name c)))))

(defun peer-closed (what)
  "Signal TLS-PEER-CLOSED."
  (error 'tls-peer-closed :what what))

;;; Encrypted Client Hello status values.  Both backends report these, so
;;; callers can switch without changing their ECH logic.
(defconstant +tls-ech-status-success+ 1)
(defconstant +tls-ech-status-grease+ 2)
(defconstant +tls-ech-status-grease-ech+ 3)
(defconstant +tls-ech-status-backend+ 4)
(defconstant +tls-ech-status-failed+ 0)
(defconstant +tls-ech-status-not-tried+ -101)
(defconstant +tls-ech-status-bad-name+ -102)
(defconstant +tls-ech-status-not-configured+ -103)
;; OpenSSL 4 emits these two when ECH was attempted and the server supplied
;; its own ECHConfigList for a retry.
(defconstant +tls-ech-status-failed-ech+ -105)
(defconstant +tls-ech-status-failed-ech-bad-name+ -106)