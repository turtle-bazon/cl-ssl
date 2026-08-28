;;;; cl-ssl-ffi.asd -- ASDF system definition for cl-ssl-ffi
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: Apache License 2.0 (see LICENSE)

(asdf:defsystem :cl-ssl-ffi
  :description "Modern Common Lisp FFI bindings to libssl/libcrypto."
  :version "0.0.1.0"
  :license "Apache-2.0"
  :author "cl-ssl-ffi contributors"
  :depends-on (:cffi
               :trivial-gray-streams)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "package")
                             (:file "conditions")
                             (:file "ffi")
                             (:file "init")
                             (:file "bio")
                             (:file "context")
                             (:file "ssl")
                             (:file "streams")))))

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
                             (:file "test-streams")))))
