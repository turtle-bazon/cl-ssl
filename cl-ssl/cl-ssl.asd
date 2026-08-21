(defsystem #:cl-ssl
  :description "Pure Common Lisp TLS 1.2 implementation"
  :author "Azamat S. Kalimoulline"
  :license "MIT"
  :depends-on (#:ironclad #:flexi-streams #:bordeaux-threads #:cl-base64)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "asn1")
                             (:file "x509")
                             (:file "crypto")
                             (:file "record")
                             (:file "handshake")
                             (:file "context")
                             (:file "main")
                             (:file "listener")))))
