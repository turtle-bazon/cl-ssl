;;;; cl-ssl-ffi.asd -- ASDF system definition for cl-ssl-ffi
;;;;
;;;; Copyright 2026 cl-ssl-ffi contributors
;;;; License: GPL-3.0-or-later (see LICENSE)

(asdf:defsystem :cl-ssl-ffi
  :description "Modern Common Lisp FFI bindings to libssl/libcrypto."
  :version "0.0.1.0"
  :license "GPL-3.0-or-later"
  :author "cl-ssl-ffi contributors"
  :depends-on (:cl-ssl-conditions :cl-ssl-lisp-core :cffi
               :cl-cht
               :trivial-gray-streams
               :bordeaux-threads)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "package")
                             (:file "conditions")
                             (:file "ffi")
                             (:file "init")
                             (:file "bio")
                             (:file "ech")
                             (:file "context")
                             (:file "ssl")
                             (:file "streams")
                             (:file "crypto")))))

(asdf:defsystem :cl-ssl-ffi/test
  :description "Tests for cl-ssl-ffi."
  :version "0.0.1.0"
  :license "GPL-3.0-or-later"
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
