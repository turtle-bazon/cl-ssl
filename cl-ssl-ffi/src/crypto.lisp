;;;; crypto.lisp -- OpenSSL EVP-based AES-GCM for QUIC packet protection
;;;;
;;;; When :ssl-backend-ffi is selected, QUIC packet crypto (AES-128-GCM)
;;;; should use OpenSSL's EVP instead of the pure-Lisp path in
;;;; cl-ssl-lisp.  This file overrides cl-ssl.crypto:aes-128-gcm-* when
;;;; loaded, so cl-pnet-quic (which calls cl-ssl.crypto directly) gets the fast
;;;; path automatically.

(in-package #:cl-ssl-ffi)

;; Ensure the cl-ssl.crypto package exists (created by cl-ssl-lisp, loaded
;; first).  We redefine its crypto primitives here with EVP implementations.
;; cl-ssl.crypto package is created by cl-ssl-lisp-core (a dependency).
;; We only override the AES-GCM primitives here with EVP implementations.

(cffi:define-foreign-library libcrypto
  (:unix (:or "libcrypto.so.3" "libcrypto.so.1.1" "libcrypto.so"))
  ;; Windows: libcrypto-<major>-x64.dll (OpenSSL 4 vs 3); try both.
  (:windows (:or "libcrypto-4-x64.dll" "libcrypto-3-x64.dll" "libcrypto-1_1-x64.dll" "libcrypto.dll"))
  (t (:default "libcrypto")))
(cffi:use-foreign-library libcrypto)

(cffi:defcfun ("EVP_CIPHER_CTX_new" %evp-ctx-new) :pointer)
(cffi:defcfun ("EVP_CIPHER_CTX_free" %evp-ctx-free) :void (ctx :pointer))
(cffi:defcfun ("EVP_aes_128_gcm" %evp-aes-128-gcm) :pointer)
(cffi:defcfun ("EVP_aes_256_gcm" %evp-aes-256-gcm) :pointer)
(cffi:defcfun ("EVP_EncryptInit_ex" %evp-encrypt-init) :int
  (ctx :pointer) (cipher :pointer) (impl :pointer) (key :pointer) (iv :pointer))
(cffi:defcfun ("EVP_DecryptInit_ex" %evp-decrypt-init) :int
  (ctx :pointer) (cipher :pointer) (impl :pointer) (key :pointer) (iv :pointer))
(cffi:defcfun ("EVP_CIPHER_CTX_ctrl" %evp-ctx-ctrl) :int
  (ctx :pointer) (type :int) (arg :int) (ptr :pointer))
(cffi:defcfun ("EVP_EncryptUpdate" %evp-encrypt-update) :int
  (ctx :pointer) (out :pointer) (outl :pointer) (in :pointer) (inl :int))
(cffi:defcfun ("EVP_EncryptFinal_ex" %evp-encrypt-final) :int
  (ctx :pointer) (out :pointer) (outl :pointer))
(cffi:defcfun ("EVP_DecryptUpdate" %evp-decrypt-update) :int
  (ctx :pointer) (out :pointer) (outl :pointer) (in :pointer) (inl :int))
(cffi:defcfun ("EVP_DecryptFinal_ex" %evp-decrypt-final) :int
  (ctx :pointer) (out :pointer) (outl :pointer))

(defconstant +evp-ctrl-gcm-set-ivlen+ 9)
(defconstant +evp-ctrl-gcm-get-tag+ 16)
(defconstant +evp-ctrl-gcm-set-tag+ 17)

(defun %gcm-cipher (key)
  "The EVP cipher for KEY's length.
cl-ssl selects the TLS 1.3 suite by hash, and AES-256-GCM-SHA384 is on the
table, so a 32-byte key must get the 256 cipher: handing it to AES-128 makes
OpenSSL read 16 bytes of the key and accept the result, which is a silently
wrong keystream rather than an error."
  (if (= (length key) 32) (%evp-aes-256-gcm) (%evp-aes-128-gcm)))

(defun %simple-octets (bytes)
  "BYTES as a simple octet vector, so CFFI can point at it without copying.
A caller's adjustable buffer is copied once; everything the QUIC packet path
passes is already simple."
  (if (typep bytes '(simple-array (unsigned-byte 8) (*)))
      bytes
      (coerce bytes '(simple-array (unsigned-byte 8) (*)))))

;; Override cl-ssl.crypto:aes-128-gcm-encrypt-in-place
(defun cl-ssl.crypto::aes-128-gcm-encrypt-in-place (key iv data aad &key (end (length data)) (start 0))
  (let* ((n (- end start))
         (simple (%simple-octets data))
         (key (%simple-octets key))
         (iv (%simple-octets iv))
         (aad (and aad (%simple-octets aad)))
         (tag (make-array 16 :element-type '(unsigned-byte 8)))
         (ctx (%evp-ctx-new))
         (outlen (cffi:foreign-alloc :int)))
    (unwind-protect
         (labels ((run (data-ptr key-ptr iv-ptr aad-ptr)
                    (%evp-encrypt-init ctx (%gcm-cipher key)
                                       (cffi:null-pointer) (cffi:null-pointer)
                                       (cffi:null-pointer))
                    (%evp-ctx-ctrl ctx +evp-ctrl-gcm-set-ivlen+ (length iv)
                                   (cffi:null-pointer))
                    (%evp-encrypt-init ctx (cffi:null-pointer) (cffi:null-pointer)
                                       key-ptr iv-ptr)
                    (when aad
                      (%evp-encrypt-update ctx (cffi:null-pointer) outlen
                                           aad-ptr (length aad)))
                    (%evp-encrypt-update ctx data-ptr outlen data-ptr n)
                    (%evp-encrypt-final
                     ctx
                     (cffi:mem-aptr data-ptr :unsigned-char
                                    (cffi:mem-ref outlen :int))
                     outlen)
                    (cffi:with-pointer-to-vector-data (tag-ptr tag)
                      (%evp-ctx-ctrl ctx +evp-ctrl-gcm-get-tag+ 16 tag-ptr))))
           ;; Point OpenSSL at the caller's own vector: the old path copied
           ;; every packet into fresh foreign memory one byte at a time and
           ;; copied the result back, which dominated the receive path.
           (cffi:with-pointer-to-vector-data (data-ptr simple)
             (let ((region-ptr (cffi:inc-pointer data-ptr start)))
               (cffi:with-pointer-to-vector-data (key-ptr key)
                 (cffi:with-pointer-to-vector-data (iv-ptr iv)
                   (if aad
                       (cffi:with-pointer-to-vector-data (aad-ptr aad)
                         (run region-ptr key-ptr iv-ptr aad-ptr))
                       (run region-ptr key-ptr iv-ptr
                            (cffi:null-pointer))))))))
      (%evp-ctx-free ctx)
      (cffi:foreign-free outlen))
    (unless (eq simple data)
      (replace data simple))
    (values data tag)))

(defun cl-ssl.crypto::aes-128-gcm-encrypt (key iv data &optional aad)
  "Encrypt data with AES-128-GCM via OpenSSL EVP. Returns (values ciphertext tag)."
  (cl-ssl.crypto::aes-128-gcm-encrypt-in-place key iv (copy-seq data) aad))

(defun cl-ssl.crypto::aes-128-gcm-decrypt-in-place (key iv data tag &optional aad)
  "Verify TAG over DATA via OpenSSL EVP, then decrypt in place. Returns DATA or NIL.
OpenSSL works directly on DATA's storage: the tag is checked before anything
is returned, and a caller that gets NIL discards the packet. GCM only
authenticates at the end, so by then the plaintext is already in DATA; a
failure zeroes it rather than leaving unauthenticated plaintext where a caller
might read it."
  (let* ((len (length data))
         (simple (%simple-octets data))
         (key (%simple-octets key))
         (iv (%simple-octets iv))
         (tag (%simple-octets tag))
         (aad (and aad (%simple-octets aad)))
         (ctx (%evp-ctx-new))
         (outlen (cffi:foreign-alloc :int))
         (ret 0))
    (unwind-protect
         (labels ((run (data-ptr key-ptr iv-ptr tag-ptr aad-ptr)
                    (%evp-decrypt-init ctx (%gcm-cipher key)
                                       (cffi:null-pointer) (cffi:null-pointer)
                                       (cffi:null-pointer))
                    (%evp-ctx-ctrl ctx +evp-ctrl-gcm-set-ivlen+ (length iv)
                                   (cffi:null-pointer))
                    (%evp-decrypt-init ctx (cffi:null-pointer) (cffi:null-pointer)
                                       key-ptr iv-ptr)
                    (when aad
                      (%evp-decrypt-update ctx (cffi:null-pointer) outlen
                                           aad-ptr (length aad)))
                    (%evp-decrypt-update ctx data-ptr outlen data-ptr len)
                    (%evp-ctx-ctrl ctx +evp-ctrl-gcm-set-tag+ (length tag) tag-ptr)
                    (setf ret
                          (%evp-decrypt-final
                           ctx
                           (cffi:mem-aptr data-ptr :unsigned-char
                                          (cffi:mem-ref outlen :int))
                           outlen))))
           (cffi:with-pointer-to-vector-data (data-ptr simple)
             (cffi:with-pointer-to-vector-data (key-ptr key)
               (cffi:with-pointer-to-vector-data (iv-ptr iv)
                 (cffi:with-pointer-to-vector-data (tag-ptr tag)
                   (if aad
                       (cffi:with-pointer-to-vector-data (aad-ptr aad)
                         (run data-ptr key-ptr iv-ptr tag-ptr aad-ptr))
                       (run data-ptr key-ptr iv-ptr tag-ptr
                            (cffi:null-pointer))))))))
      (%evp-ctx-free ctx)
      (cffi:foreign-free outlen))
    (if (zerop ret)
        (progn
          (fill simple 0)
          (unless (eq simple data)
            (replace data simple))
          nil)
        (progn
          (unless (eq simple data)
            (replace data simple))
          data))))

(defun cl-ssl.crypto::aes-128-gcm-decrypt (key iv ciphertext tag &optional aad)
  "Decrypt AES-128-GCM via OpenSSL EVP. Returns plaintext or NIL on auth failure."
  (cl-ssl.crypto::aes-128-gcm-decrypt-in-place key iv (copy-seq ciphertext) tag aad))

;; AES-256 shares the AES-128 entry points: the key length picks the cipher.
(defun cl-ssl.crypto::aes-256-gcm-encrypt-in-place (key iv data aad &key (end (length data)) (start 0))
  (cl-ssl.crypto::aes-128-gcm-encrypt-in-place key iv data aad :end end :start start))

(defun cl-ssl.crypto::aes-256-gcm-encrypt (key iv data &optional aad)
  (cl-ssl.crypto::aes-128-gcm-encrypt key iv data aad))

(defun cl-ssl.crypto::aes-256-gcm-decrypt (key iv ciphertext tag &optional aad)
  (cl-ssl.crypto::aes-128-gcm-decrypt key iv ciphertext tag aad))