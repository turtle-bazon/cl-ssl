(eval-when (:compile-toplevel :load-toplevel :execute)
  (when (find-package "CL-SSL") (pushnew :cl-ssl *features*)))
;;; Enable ironclad-unsafe's SBCL x86-64 assembly (AES-NI / PCLMULQDQ) when
;;; it gets (re)compiled after this file is read. Safe on every CPU:
;;; ironclad-unsafe checks hardware support at runtime and falls back to
;;; portable code. If it was already compiled without the feature, wipe its
;;; fasl cache once to pick this up.


(defsystem #:cl-ssl-lisp
  :description "Pure Common Lisp TLS 1.0-1.3 implementation (client and server)"
  :author "Azamat S. Kalimoulline"
  :version "0.0.1.0"
  :license "GPL-3.0-or-later"
  :depends-on (#:cl-ssl-lisp-core)
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "context")
                             (:file "stream")
                             (:file "dtls-record")
                             (:file "dtls-message")
                             (:file "dtls")))))
