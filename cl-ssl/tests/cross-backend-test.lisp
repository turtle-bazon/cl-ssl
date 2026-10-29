(in-package #:cl-user)

(defpackage #:cl-ssl-cross-tests
  (:use #:cl #:fiveam)
  (:import-from #:cl-ssl #:with-ssl-backend #:make-tls-context))

(in-package #:cl-ssl-cross-tests)

(def-suite cl-ssl-cross-suite :description "Cross-backend TLS tests")
(in-suite cl-ssl-cross-suite)

(test basic-context-creation
  (dolist (backend '(:lisp :ffi))
    (with-ssl-backend (backend)
      (let ((ctx (cl-ssl:make-tls-context :protocols '(:tls-1.2 :tls-1.3))))
        (is (not (null ctx)))))))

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