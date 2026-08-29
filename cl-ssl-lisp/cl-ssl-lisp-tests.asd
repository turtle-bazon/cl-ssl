(defsystem #:cl-ssl-lisp-tests
  :description "Tests for cl-ssl-lisp"
  :author "Azamat S. Kalimoulline"
  :license "MIT"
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
                             (:file "run-tests")))))
