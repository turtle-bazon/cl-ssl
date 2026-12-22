;;;; test-streams.lisp -- Tests for Gray streams integration
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(in-package :cl-ssl-ffi/test)
(in-suite :cl-ssl-ffi)

(defun make-sock-stream ()
  "Create a simple binary stream for testing.
Returns the stream and the temporary pathname beside it."
  (let ((path (merge-pathnames
               (format nil "cl-ssl-ffi-test-~D-~D"
                       (get-universal-time) (random 1000000))
               (uiop:temporary-directory))))
    (values (open path :direction :io :element-type '(unsigned-byte 8)
                       :if-exists :supersede :if-does-not-exist :create)
            path)))

;;; ---------------------------------------------------------------------------
;;; Stream class
;;; ---------------------------------------------------------------------------

(test ssl-stream-class
  "Test that ssl-stream is a proper Gray stream."
  (with-ssl-context (ctx :method :client)
    (multiple-value-bind (sock-stream path) (make-sock-stream)
      (unwind-protect
           (let ((ssl-stream (make-instance 'ssl-stream
                                            :connection (make-ssl-connection ctx)
                                            :context ctx
                                            :underlying-stream sock-stream)))
             (is (typep ssl-stream 'trivial-gray-streams:fundamental-binary-input-stream))
             (is (typep ssl-stream 'trivial-gray-streams:fundamental-binary-output-stream))
             (is (not (ssl-stream-freed-p ssl-stream)))
             (close ssl-stream)
             (is (ssl-stream-freed-p ssl-stream)))
        (ignore-errors (close sock-stream))
        (ignore-errors (delete-file path))))))

;;; ---------------------------------------------------------------------------
;;; Close behavior
;;; ---------------------------------------------------------------------------

(test ssl-stream-close
  "Test closing an SSL stream."
  (with-ssl-context (ctx :method :client)
    (multiple-value-bind (sock-stream path) (make-sock-stream)
      (unwind-protect
           (let ((ssl-stream (make-instance 'ssl-stream
                                            :connection (make-ssl-connection ctx)
                                            :context ctx
                                            :underlying-stream sock-stream)))
             (close ssl-stream)
             (is (ssl-stream-freed-p ssl-stream))
             ;; Closing again should be safe
             (close ssl-stream)
             (is (ssl-stream-freed-p ssl-stream)))
        (ignore-errors (close sock-stream))
        (ignore-errors (delete-file path))))))
