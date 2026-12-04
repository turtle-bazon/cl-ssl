(asdf:defsystem #:cl-ssl-lisp-core
  :description "Pure Common Lisp TLS crypto, x509, handshake and record"
  :author "Azamat S. Kalimoulline"
  :version "0.0.1.0"
  :license "GPL-3.0-or-later"
  :depends-on (#:cl-ssl-conditions #:flexi-streams #:bordeaux-threads #:cl-base64
               #:trivial-gray-streams
               "ironclad-unsafe/cipher/aes"
               "ironclad-unsafe/digest/sha1" "ironclad-unsafe/digest/sha256"
               "ironclad-unsafe/digest/sha512" "ironclad-unsafe/digest/md5"
               "ironclad-unsafe/mac/hmac" "ironclad-unsafe/mac/poly1305"
               "ironclad-unsafe/public-key/rsa" "ironclad-unsafe/public-key/curve25519"
               "ironclad-unsafe/public-key/secp256r1" "ironclad-unsafe/public-key/secp384r1" "ironclad-unsafe/public-key/secp521r1"
               "ironclad-unsafe/public-key/ed25519"
               "ironclad-unsafe/public-key/ml-kem"
               "ironclad-unsafe/public-key/ml-dsa")
  :serial t
  :components ((:module "src"
                :serial t
                :components ((:file "packages")
                             (:file "structs")
                             (:file "asn1")
                             (:file "x509")
                             (:file "pclmul")
                             (:file "pclmul-glue")
                             (:file "crypto")
                             (:file "ech")
                             (:file "buffered-stream")
                             (:file "record")
                             (:file "handshake")
                             (:file "main")
                             (:file "certificate")))))
