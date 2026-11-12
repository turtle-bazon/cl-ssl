(defsystem "cl-ssl-tests"
  :description "Cross-backend tests for cl-ssl (run against both :lisp and :ffi)"
  :version "0.0.1.0"
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-ssl" "fiveam")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "cross-backend-test"))))
  :perform (test-op (op c)
             (uiop:symbol-call :fiveam :run! (uiop:find-symbol* :cl-ssl-cross-suite :cl-ssl-cross-tests))))