(defsystem "cl-ssl-tests"
  :description "Tests for cl-ssl"
  :version "0.0.1.0"
  :author "cl-ssl contributors"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-ssl"
               "fiveam"
               "trivial-gray-streams"
               "bordeaux-threads"
               "flexi-streams"
               (:feature (:not :ssl-backend-ffi) "cl-ssl-lisp-tests")
               (:feature :ssl-backend-ffi "cl-ssl-ffi/test"))
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "cross-backend-test"))))
  :perform (test-op (op c)
             (unless (uiop:symbol-call :cl-ssl-cross-tests :run-cross-tests)
               (error "cl-ssl-tests failed"))))