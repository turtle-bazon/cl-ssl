(in-package #:cl-user)

(defpackage #:cl-ssl-cross-tests
  (:use #:cl #:fiveam)
  (:import-from #:cl-ssl #:with-ssl-backend #:make-tls-context #:tls-handshake
                #:tls-send-application-data #:tls-receive-application-data
                #:tls-context-load-certificate #:tls-context-load-private-key))

(in-package #:cl-ssl-cross-tests)

(def-suite cl-ssl-cross-suite :description "Cross-backend TLS tests")
(in-suite cl-ssl-cross-suite)

(defparameter *cert-dir*
  (merge-pathnames "tests/certs/" (asdf:system-source-directory :cl-ssl-lisp)))

(defun cert-file (name) (merge-pathnames name *cert-dir*))

(defun make-server-context ()
  (let ((ctx (cl-ssl:make-tls-context :protocols '(:tls-1.2 :tls-1.3))))
    (cl-ssl:tls-context-load-certificate ctx (cert-file "server-cert.pem"))
    (cl-ssl:tls-context-load-private-key ctx (cert-file "server-key.pem"))
    ctx))

(defun make-client-context ()
  (cl-ssl:make-tls-context :protocols '(:tls-1.2 :tls-1.3)))

(defclass mem-stream (sb-gray:fundamental-binary-stream)
  ((data :initform (make-array 0 :element-type '(unsigned-byte 8)
                                :adjustable t :fill-pointer 0))
   (pos :initform 0)))

(defmethod stream-element-type ((s mem-stream)) '(unsigned-byte 8))

(defmethod sb-gray:stream-read-byte ((s mem-stream))
  (with-slots (data pos) s
    (if (< pos (fill-pointer data))
        (prog1 (aref data pos) (incf pos))
        (error 'cl-ssl:tls-need-more-input :stream s))))

(defmethod sb-gray:stream-write-byte ((s mem-stream) byte)
  (with-slots (data) s
    (vector-push-extend byte data)
    byte))

(defmethod sb-gray:stream-read-sequence ((s mem-stream) seq &optional (start 0) end)
  (let ((end (or end (length seq))))
    (with-slots (data pos) s
      (let ((n (min (- end start) (- (fill-pointer data) pos))))
        (when (< n 0) (setf n 0))
        (replace seq data :start1 start :start2 pos :end2 (+ pos n))
        (incf pos n)
        (if (zerop n)
            (error 'cl-ssl:tls-need-more-input :stream s)
            n)))))

(defmethod sb-gray:stream-write-sequence ((s mem-stream) seq &optional (start 0) end)
  (let ((end (or end (length seq))))
    (with-slots (data) s
      (loop for i from start below end do (vector-push-extend (aref seq i) data)))
    seq))

(test basic-context-creation
  (dolist (backend '(:lisp :ffi))
    (with-ssl-backend (backend)
      (let ((ctx (cl-ssl:make-tls-context :protocols '(:tls-1.2 :tls-1.3))))
        (is (not (null ctx)))
        (is (eq (cl-ssl:ssl-backend) backend))))))

(test min-version-max-version
  (dolist (backend '(:lisp :ffi))
    (with-ssl-backend (backend)
      (let ((ctx (cl-ssl:make-tls-context :min-version :tls-1.2 :max-version :tls-1.3)))
        (is (not (null ctx)))
        (is (member :tls-1.2 (cl-ssl:tls-context-protocols ctx)))
        (is (member :tls-1.3 (cl-ssl:tls-context-protocols ctx)))))))

(test protocols-and-min-max-equivalent
  (dolist (backend '(:lisp :ffi))
    (with-ssl-backend (backend)
      (let ((ctx1 (cl-ssl:make-tls-context :protocols '(:tls-1.2 :tls-1.3)))
            (ctx2 (cl-ssl:make-tls-context :min-version :tls-1.2 :max-version :tls-1.3)))
        (is (equal (sort (copy-list (cl-ssl:tls-context-protocols ctx1)) #'string<)
                   (sort (copy-list (cl-ssl:tls-context-protocols ctx2)) #'string<)))))))