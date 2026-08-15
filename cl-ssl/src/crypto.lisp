(in-package #:cl-ssl.crypto)

;;; Cryptographic operations using ironclad (pure CL)

(defun sha256 (data)
  "Compute SHA-256 hash."
  (ironclad:digest-sequence :sha256 data))

(defun sha384 (data)
  "Compute SHA-384 hash."
  (ironclad:digest-sequence :sha384 data))

(defun sha512 (data)
  "Compute SHA-512 hash."
  (ironclad:digest-sequence :sha512 data))

(defun hmac-sha256 (key data)
  "Compute HMAC-SHA256."
  (let ((hmac (ironclad:make-hmac key :sha256)))
    (ironclad:update-hmac hmac data)
    (ironclad:hmac-digest hmac)))

(defun hmac-sha384 (key data)
  "Compute HMAC-SHA384."
  (let ((hmac (ironclad:make-hmac key :sha384)))
    (ironclad:update-hmac hmac data)
    (ironclad:hmac-digest hmac)))

(defun generate-random-bytes (n)
  "Generate N random bytes."
  (ironclad:random-data n))

;;; AES operations

(defun aes-128-cbc-encrypt (key iv data)
  "Encrypt data with AES-128-CBC."
  (let ((cipher (ironclad:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (encrypted (copy-seq data)))
    (ironclad:encrypt-in-place cipher encrypted)
    encrypted))

(defun aes-128-cbc-decrypt (key iv data)
  "Decrypt data with AES-128-CBC."
  (let ((cipher (ironclad:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (decrypted (copy-seq data)))
    (ironclad:decrypt-in-place cipher decrypted)
    decrypted))

(defun aes-256-cbc-encrypt (key iv data)
  "Encrypt data with AES-256-CBC."
  (let ((cipher (ironclad:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (encrypted (copy-seq data)))
    (ironclad:encrypt-in-place cipher encrypted)
    encrypted))

(defun aes-256-cbc-decrypt (key iv data)
  "Decrypt data with AES-256-CBC."
  (let ((cipher (ironclad:make-cipher :aes :mode :cbc :key key :initialization-vector iv))
        (decrypted (copy-seq data)))
    (ironclad:decrypt-in-place cipher decrypted)
    decrypted))

;;; ECDH operations

(defun ecdh-generate-key (curve)
  "Generate ECDH key pair. Returns (values private-key-x public-key-bytes)."
  (let ((x (ironclad:random-data 32)))
    (let ((pub (ecase curve
                 (:secp256r1 (ironclad:secp256r1-public-key x))
                 (:secp384r1 (ironclad:secp384r1-public-key x))
                 (:secp521r1 (ironclad:secp521r1-public-key x)))))
      (values x pub))))

(defun ecdh-agree (private-key-x peer-public-key-bytes &optional (curve :secp256r1))
  "Compute ECDH shared secret. PRIVATE-KEY-X is raw scalar bytes. PEER-PUBLIC-KEY-BYTES is 65-byte uncompressed point."
  (let ((point (ironclad:ec-decode-point curve peer-public-key-bytes))
        (scalar (ironclad:ec-decode-scalar curve private-key-x)))
    (let ((shared-point (ironclad:ec-scalar-mult point scalar)))
      (ironclad:ec-destructure-point curve shared-point))))
