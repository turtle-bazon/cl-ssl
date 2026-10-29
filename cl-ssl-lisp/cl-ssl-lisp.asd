(eval-when (:compile-toplevel :load-toplevel :execute)
  (when (find-package "CL-SSL") (pushnew :cl-ssl *features*)))
;;; Enable ironclad's SBCL x86-64 assembly (AES-NI / PCLMULQDQ) when
;;; ironclad gets (re)compiled after this file is read. Safe on every CPU:
;;; ironclad checks hardware support at runtime and falls back to portable
;;; code. If ironclad was already compiled without the feature, wipe its
;;; fasl cache once to pick this up.


(defsystem #:cl-ssl-lisp
  :description "Pure Common Lisp TLS 1.0-1.3 implementation (client and server)"
  :author "Azamat S. Kalimoulline"
  :version "0.0.1.0"
  :license "GPL-3.0"
  :depends-on (#:cl-ssl-conditions #:flexi-streams #:bordeaux-threads #:cl-base64
               #:trivial-gray-streams
               ;; Narrow leaf subsystems, not the "ironclad-unsafe" aggregate.
               "ironclad-unsafe/cipher/aes"
               "ironclad-unsafe/digest/sha1" "ironclad-unsafe/digest/sha256"
               "ironclad-unsafe/digest/sha512" "ironclad-unsafe/digest/md5"
               "ironclad-unsafe/mac/hmac" "ironclad-unsafe/mac/poly1305"
               "ironclad-unsafe/public-key/rsa" "ironclad-unsafe/public-key/curve25519"
               "ironclad-unsafe/public-key/secp256r1" "ironclad-unsafe/public-key/secp384r1" "ironclad-unsafe/public-key/secp521r1"
               "ironclad-unsafe/public-key/ed25519")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "asn1")
                             (:file "x509")
                             (:file "pclmul")
                             (:file "pclmul-glue")
                             (:file "crypto")
                             (:file "buffered-stream")
                             (:file "record")
                             (:file "handshake")
                             (:file "context" :if-feature (:not :ssl-backend-ffi))
                             (:file "main")
                             (:file "stream" :if-feature (:not :cl-ssl))
                             (:file "certificate")))))
