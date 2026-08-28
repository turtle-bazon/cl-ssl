;;;; cl-ssl-ffi.test.asd -- ASDF system definition for cl-ssl-ffi tests
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: Apache License 2.0

(asdf:defsystem :cl-ssl-ffi/test
  :description "Tests for cl-ssl-ffi."
  :version "0.0.1.0"
  :license "Apache-2.0"
  :depends-on (:cl-ssl-ffi :fiveam)
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "package")
                             (:file "test-init")
                             (:file "test-context")
                             (:file "test-ssl")
                             (:file "test-streams"))))
  :perform (test-op (op c)
             (uiop:symbol-call :fiveam :run! :cl-ssl-ffi)))
