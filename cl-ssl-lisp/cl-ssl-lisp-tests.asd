(defsystem #:cl-ssl-lisp-tests
  :description "Tests for cl-ssl-lisp"
  :author "Azamat S. Kalimoulline"
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on (#:cl-ssl #:fiveam #:ironclad)
  :serial t
  :components ((:module "tests"
                :serial t
                :components ((:file "packages")
                             (:file "asn1-test")
                             (:file "x509-test")
                             (:file "crypto-test")
                             (:file "record-test")
                             (:file "handshake-test")
                             (:file "tls13-test")
                             (:file "e2e-test")
                             (:file "version-test")
                             (:file "run-tests")))))
