;;;; conditions.lisp -- Error conditions for cl-ssl-ffi
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi)

(define-condition ssl-error (cl-ssl:tls-error)
  ((error-code
    :initarg :error-code
    :initform nil
    :reader ssl-error-code
    :documentation "The numeric error code from OpenSSL.")
   (error-message
    :initarg :error-message
    :initform nil
    :reader ssl-error-message
    :documentation "Human-readable error message.")
   (error-queue
    :initarg :error-queue
    :initform nil
    :reader ssl-error-queue
    :documentation "List of errors from the OpenSSL error queue."))
  (:report (lambda (condition stream)
             (format stream "SSL error: ~A~@[ (code: ~A)~]~@[~%  Queue: ~{~A~^~%  ~}~]"
                     (ssl-error-message condition)
                     (ssl-error-code condition)
                     (ssl-error-queue condition))))
  (:documentation "Base condition for all SSL errors."))

(define-condition ssl-initialization-error (ssl-error)
  ()
  (:report (lambda (condition stream)
             (format stream "Failed to initialize SSL library: ~A"
                     (or (ssl-error-message condition)
                         "unknown error"))))
  (:documentation "Signaled when OpenSSL library initialization fails."))

(define-condition ssl-context-error (ssl-error)
  ()
  (:report (lambda (condition stream)
             (format stream "SSL context error: ~A"
                     (or (ssl-error-message condition)
                         "failed to create or configure SSL context"))))
  (:documentation "Signaled when SSL context operations fail."))

(define-condition ssl-connection-error (ssl-error cl-ssl:tls-handshake-error)
  ()
  (:report (lambda (condition stream)
             (format stream "SSL connection error: ~A"
                     (or (ssl-error-message condition)
                         "handshake or connection failed"))))
  (:documentation "Signaled when SSL connection operations fail."))

(define-condition ssl-io-error (ssl-error cl-ssl:tls-io-error)
  ()
  (:report (lambda (condition stream)
             (format stream "SSL I/O error: ~A"
                     (or (ssl-error-message condition)
                         "read or write operation failed"))))
  (:documentation "Signaled when SSL I/O operations fail."))

(define-condition ssl-certificate-error (ssl-error cl-ssl:tls-certificate-error)
  ()
  (:report (lambda (condition stream)
             (format stream "SSL certificate error: ~A"
                     (or (ssl-error-message condition)
                         "certificate verification failed"))))
  (:documentation "Signaled when certificate operations fail."))

(define-condition ssl-verification-error (ssl-error cl-ssl:tls-certificate-error)
  ()
  (:report (lambda (condition stream)
             (format stream "SSL verification error: ~A"
                     (or (ssl-error-message condition)
                         "peer verification failed"))))
  (:documentation "Signaled when peer verification fails."))

(define-condition ssl-shutdown-error (ssl-error)
  ()
  (:report (lambda (condition stream)
             (format stream "SSL shutdown error: ~A"
                     (or (ssl-error-message condition)
                         "clean shutdown failed"))))
  (:documentation "Signaled when SSL shutdown fails."))

;;; Error queue handling

(defun drain-error-queue ()
  "Drain all pending errors from the OpenSSL error queue.
Returns a list of (code function-name reason) triples."
  (let ((errors nil))
    (loop
      (let ((err (foreign-funcall "ERR_get_error" :unsigned-long)))
        (when (zerop err)
          (return (nreverse errors)))
        (let ((buf (foreign-alloc :char :count 256)))
          (setf (mem-ref buf :unsigned-char 0) 0)
          (unwind-protect
               (progn
                 (foreign-funcall "ERR_error_string_n"
                                  :unsigned-long err
                                  :pointer buf
                                  :unsigned-long 256
                                  :pointer)
                 (push (list (foreign-string-to-lisp buf :encoding :utf-8))
                       errors))
            (foreign-free buf)))))))

(defun collect-error-info ()
  "Collect error information from the OpenSSL error queue.
Returns a list of error strings."
  (drain-error-queue))

(defmacro with-error-check ((&key (error-type 'ssl-error)
                                  (message "SSL operation failed"))
                            &body body)
  "Execute BODY and check for SSL errors. Signals ERROR-TYPE on failure."
  (let ((result (gensym "RESULT")))
    `(let ((,result (progn ,@body)))
       (unless (plusp ,result)
         (let ((errors (collect-error-info)))
           (error ',error-type
                  :error-code ,result
                  :error-message ,message
                  :error-queue errors)))
       ,result)))
