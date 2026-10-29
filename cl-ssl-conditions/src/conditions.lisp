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

(defun peer-closed (what)
  "Signal TLS-PEER-CLOSED."
  (error 'tls-peer-closed :what what))