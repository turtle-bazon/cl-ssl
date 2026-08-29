(in-package #:cl-ssl-lisp-tests)

(def-suite crypto-suite
  :description "Cryptographic operations tests")

(in-suite crypto-suite)

(test sha256-hash
  "Test SHA-256 hashing"
  (let ((data (flexi-streams:string-to-octets "hello" :external-format :utf-8))
        (expected #(#x2C #xF2 #x4D #xBA #x5F #xB0 #xA3 #x0E
                    #x26 #xE8 #x3B #x2A #xC5 #xB9 #xE2 #x9E
                    #x1B #x16 #x1E #x5C #x1F #xA7 #x42 #x5E
                    #x73 #x04 #x33 #x62 #x93 #x8B #x98 #x24)))
    (is (equalp (cl-ssl.crypto:sha256 data) expected))))

(test hmac-sha256
  "Test HMAC-SHA256"
  (let ((key (cl-ssl.crypto:generate-random-bytes 32))
        (data (flexi-streams:string-to-octets "test" :external-format :utf-8)))
    (let ((result (cl-ssl.crypto:hmac-sha256 key data)))
      (is (= (length result) 32))
      (is (equalp result (cl-ssl.crypto:hmac-sha256 key data))))))

(test aes-128-cbc
  "Test AES-128-CBC encryption/decryption"
  (let ((key (cl-ssl.crypto:generate-random-bytes 16))
        (iv (cl-ssl.crypto:generate-random-bytes 16))
        (data (flexi-streams:string-to-octets "hello world!12345" :external-format :utf-8)))
    (let ((encrypted (cl-ssl.crypto:aes-128-cbc-encrypt key iv data)))
      (is (not (equalp encrypted data)))
      (let ((decrypted (cl-ssl.crypto:aes-128-cbc-decrypt key iv encrypted)))
        (is (equalp decrypted data))))))

(test aes-256-cbc
  "Test AES-256-CBC encryption/decryption"
  (let ((key (cl-ssl.crypto:generate-random-bytes 32))
        (iv (cl-ssl.crypto:generate-random-bytes 16))
        (data (flexi-streams:string-to-octets "hello world!12345" :external-format :utf-8)))
    (let ((encrypted (cl-ssl.crypto:aes-256-cbc-encrypt key iv data)))
      (is (not (equalp encrypted data)))
      (let ((decrypted (cl-ssl.crypto:aes-256-cbc-decrypt key iv encrypted)))
        (is (equalp decrypted data))))))

(test random-bytes
  "Test random byte generation"
  (let ((bytes1 (cl-ssl.crypto:generate-random-bytes 32))
        (bytes2 (cl-ssl.crypto:generate-random-bytes 32)))
    (is (= (length bytes1) 32))
    (is (= (length bytes2) 32))
    (is (not (equalp bytes1 bytes2)))))

(test aes-128-gcm
  "Test AES-128-GCM encrypt/decrypt roundtrip"
  (let ((key (cl-ssl.crypto:generate-random-bytes 16))
        (iv (cl-ssl.crypto:generate-random-bytes 12))
        (data (flexi-streams:string-to-octets "hello world!" :external-format :utf-8))
        (aad (flexi-streams:string-to-octets "additional" :external-format :utf-8)))
    (multiple-value-bind (ciphertext tag)
        (cl-ssl.crypto:aes-128-gcm-encrypt key iv data aad)
      (is (not (equalp ciphertext data)))
      (is (= (length tag) 16))
      (let ((decrypted (cl-ssl.crypto:aes-128-gcm-decrypt key iv ciphertext tag aad)))
        (is (equalp decrypted data))))))

(test aes-128-gcm-no-aad
  "Test AES-128-GCM without AAD"
  (let ((key (cl-ssl.crypto:generate-random-bytes 16))
        (iv (cl-ssl.crypto:generate-random-bytes 12))
        (data (flexi-streams:string-to-octets "test" :external-format :utf-8)))
    (multiple-value-bind (ciphertext tag)
        (cl-ssl.crypto:aes-128-gcm-encrypt key iv data)
      (let ((decrypted (cl-ssl.crypto:aes-128-gcm-decrypt key iv ciphertext tag)))
        (is (equalp decrypted data))))))

(test aes-128-gcm-auth-failure
  "Test AES-128-GCM rejects tampered data"
  (let ((key (cl-ssl.crypto:generate-random-bytes 16))
        (iv (cl-ssl.crypto:generate-random-bytes 12))
        (data (flexi-streams:string-to-octets "secret" :external-format :utf-8)))
    (multiple-value-bind (ciphertext tag)
        (cl-ssl.crypto:aes-128-gcm-encrypt key iv data)
      ;; Tamper with ciphertext
      (setf (aref ciphertext 0) (logxor (aref ciphertext 0) #xFF))
      (let ((result (cl-ssl.crypto:aes-128-gcm-decrypt key iv ciphertext tag)))
        (is (null result))))))
