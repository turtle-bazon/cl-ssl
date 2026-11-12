;;;; test-streams.lisp -- Tests for Gray streams integration
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi/test)
(in-suite :cl-ssl-ffi)

(defun make-sock-stream ()
  "Create a simple binary stream for testing."
  (let ((path (format nil "/tmp/cl-ssl-ffi-test-~D" (get-universal-time))))
    (open path :direction :io :element-type '(unsigned-byte 8)
               :if-exists :supersede :if-does-not-exist :create)))

;;; ---------------------------------------------------------------------------
;;; Stream class
;;; ---------------------------------------------------------------------------

(test ssl-stream-class
  "Test that ssl-stream is a proper Gray stream."
  (with-ssl-context (ctx :method :client)
    (let* ((sock-stream (make-sock-stream))
           (ssl-stream (make-instance 'ssl-stream
                                      :connection (make-ssl-connection ctx)
                                      :context ctx
                                      :underlying-stream sock-stream)))
      (is (typep ssl-stream 'trivial-gray-streams:fundamental-binary-input-stream))
      (is (typep ssl-stream 'trivial-gray-streams:fundamental-binary-output-stream))
      (is (not (ssl-stream-freed-p ssl-stream)))
      (close ssl-stream)
      (is (ssl-stream-freed-p ssl-stream)))))

;;; ---------------------------------------------------------------------------
;;; Close behavior
;;; ---------------------------------------------------------------------------

(test ssl-stream-close
  "Test closing an SSL stream."
  (with-ssl-context (ctx :method :client)
    (let* ((sock-stream (make-sock-stream))
           (ssl-stream (make-instance 'ssl-stream
                                      :connection (make-ssl-connection ctx)
                                      :context ctx
                                      :underlying-stream sock-stream)))
      (close ssl-stream)
      (is (ssl-stream-freed-p ssl-stream))
      ;; Closing again should be safe
      (close ssl-stream)
      (is (ssl-stream-freed-p ssl-stream)))))
