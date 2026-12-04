(defsystem "cl-ssl"
  :description "TLS client and server"
  :version "0.0.1.0"
  :author "cl-ssl contributors"
  :license "GPL-3.0-or-later"
  :depends-on ("cl-ssl-conditions"
               "cl-ssl-lisp-core"
               "cl-cht"
               (:feature (:not :ssl-backend-ffi) "cl-ssl-lisp")
               (:feature :ssl-backend-ffi "cl-ssl-ffi"))
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "api")
                             (:file "backend-lisp" :if-feature (:not :ssl-backend-ffi))
                             (:file "backend-ffi" :if-feature :ssl-backend-ffi)
                             (:file "dispatcher"))))
  :perform (load-op :after (op c)
             ;; A load can reuse a fasl built under the other backend feature.
             ;; Re-assert the contract once the whole system is in place.
             (declare (ignore op c))
             (let ((check (find-symbol "ENSURE-CONSUMER-EXPORTS" :cl-ssl)))
               ;; An older cached fasl predates the check; nothing to call then.
               (when (and check (fboundp check))
                 (funcall check)))))
