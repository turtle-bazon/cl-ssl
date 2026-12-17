(defsystem "cl-ssl-tests"
  :description "Tests for cl-ssl"
  :version "0.0.1.0"
  :author "cl-ssl contributors"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-ssl" "fiveam" "trivial-gray-streams")
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "cross-backend-test"))))
  :perform (test-op (op c)
             (uiop:symbol-call :fiveam :run! (uiop:find-symbol* :cl-ssl-cross-suite :cl-ssl-cross-tests))))