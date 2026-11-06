(defsystem "cl-ssl"
  :description "Unified TLS dispatcher over cl-ssl-lisp (pure CL) or cl-ssl-ffi (OpenSSL). Select backend via feature :ssl-backend-ffi."
  :version "0.0.1.0"
  :author "pesekey"
  :license "GPL-3.0"
  :depends-on ("cl-ssl-conditions"
               "cl-ssl-lisp-core"
               (:feature (:not :ssl-backend-ffi) "cl-ssl-lisp")
               (:feature :ssl-backend-ffi "cl-ssl-ffi"))
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "api")
                             (:file "backend-lisp" :if-feature (:not :ssl-backend-ffi))
                             (:file "backend-ffi" :if-feature :ssl-backend-ffi)
                             (:file "dispatcher")))))
