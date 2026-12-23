;;;; backend.lisp -- choose the cl-ssl test backend from SSL_BACKEND.
;;;;
;;;; Load this before ASDF loads CL-SSL or CL-SSL-TESTS. The backend is a
;;;; compile-time feature (see cl-ssl/src/api.lisp), so the choice has to be
;;;; made before the first load; selecting it later would compile against the
;;;; default backend or reuse its FASLs.
;;;;
;;;;   SSL_BACKEND=lisp  (default)  cl-ssl-lisp
;;;;   SSL_BACKEND=ffi             OpenSSL via cl-ssl-ffi
;;;;
;;;; An unknown value is an error rather than a silent fallback: a typo that
;;;; quietly ran the default backend would make a green run mean nothing.
;;;;
;;;; The Makefile loads this file with SSL_BACKEND set. A direct test load
;;;; can do the same, for example:
;;;;
;;;;   SSL_BACKEND=ffi sbcl --non-interactive \
;;;;     --load cl-ssl/tests/backend.lisp \
;;;;     --eval '(ql:quickload :cl-ssl-tests)'

(in-package #:cl-user)

(require :asdf)

(defun cl-ssl-test-ssl-backend-name ()
  "The backend named by SSL_BACKEND, defaulting to lisp."
  (string-downcase (or (uiop:getenv "SSL_BACKEND") "lisp")))

(defun cl-ssl-test-select-ssl-backend ()
  "Push or remove :ssl-backend-ffi to match SSL_BACKEND; return the keyword."
  (let ((name (cl-ssl-test-ssl-backend-name)))
    (cond ((string= name "lisp")
           (setf *features* (remove :ssl-backend-ffi *features*))
           :lisp)
          ((string= name "ffi")
           (pushnew :ssl-backend-ffi *features*)
           :ffi)
          (t
           (error "SSL_BACKEND is ~S; expected one of \"lisp\", \"ffi\""
                  name)))))

(defparameter *selected-ssl-backend* (cl-ssl-test-select-ssl-backend)
  "Backend keyword selected from SSL_BACKEND for this test image.")

(format t "~&[cl-ssl-tests] backend=~A~%" *selected-ssl-backend*)

(provide 'cl-ssl-tests-backend)
