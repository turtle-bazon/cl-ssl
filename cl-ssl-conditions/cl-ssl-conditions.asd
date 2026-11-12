(defsystem "cl-ssl-conditions"
  :description "Shared TLS error conditions for cl-ssl (loaded before any backend)"
  :version "0.0.1.0"
  :author "pesekey"
  :license "GPL-3.0-or-later"
  :depends-on ()
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "conditions")))))
