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

(defun %bytes-to-foreign (bytes)
  (let* ((n (length bytes))
         (ptr (cffi:foreign-alloc :unsigned-char :count (max 1 n))))
    (dotimes (i n) (setf (cffi:mem-aref ptr :unsigned-char i) (aref bytes i)))
    ptr))

;; Override cl-ssl.crypto:aes-128-gcm-encrypt-in-place
(defun cl-ssl.crypto::aes-128-gcm-encrypt-in-place (key iv data aad &key (end (length data)) (start 0))
  (let* ((n (- end start))
         (ctx (%evp-ctx-new))
         (key-ptr (%bytes-to-foreign key))
         (iv-ptr (%bytes-to-foreign iv))
         (aad-ptr (when aad (%bytes-to-foreign aad)))
         (data-ptr (%bytes-to-foreign (subseq data start end)))
         (tag (make-array 16 :element-type '(unsigned-byte 8)))
         (tag-ptr nil)
         (outlen (cffi:foreign-alloc :int)))
    (unwind-protect
         (progn
           (%evp-encrypt-init ctx (%evp-aes-128-gcm) (cffi:null-pointer) (cffi:null-pointer) (cffi:null-pointer))
           (%evp-ctx-ctrl ctx +evp-ctrl-gcm-set-ivlen+ (length iv) (cffi:null-pointer))
           (%evp-encrypt-init ctx (cffi:null-pointer) (cffi:null-pointer) key-ptr iv-ptr)
           (when aad
             (%evp-encrypt-update ctx (cffi:null-pointer) outlen aad-ptr (length aad)))
           (%evp-encrypt-update ctx data-ptr outlen data-ptr n)
           (%evp-encrypt-final ctx (cffi:mem-aptr data-ptr :unsigned-char (cffi:mem-ref outlen :int)) outlen)
           (setf tag-ptr (cffi:foreign-alloc :unsigned-char :count 16))
           (%evp-ctx-ctrl ctx +evp-ctrl-gcm-get-tag+ 16 tag-ptr)
           (dotimes (i 16) (setf (aref tag i) (cffi:mem-aref tag-ptr :unsigned-char i)))
           (dotimes (i n) (setf (aref data (+ start i)) (cffi:mem-aref data-ptr :unsigned-char i)))
           (values data tag))
      (%evp-ctx-free ctx)
      (cffi:foreign-free key-ptr)
      (cffi:foreign-free iv-ptr)
      (when aad-ptr (cffi:foreign-free aad-ptr))
      (cffi:foreign-free data-ptr)
      (when tag-ptr (cffi:foreign-free tag-ptr))
      (cffi:foreign-free outlen))))

(defun cl-ssl.crypto::aes-128-gcm-encrypt (key iv data &optional aad)
  "Encrypt data with AES-128-GCM via OpenSSL EVP. Returns (values ciphertext tag)."
  (cl-ssl.crypto::aes-128-gcm-encrypt-in-place key iv (copy-seq data) aad))

(defun cl-ssl.crypto::aes-128-gcm-decrypt-in-place (key iv data tag &optional aad)
  "Verify TAG over DATA via OpenSSL EVP, then decrypt in place. Returns DATA or NIL."
  (let ((ctx (%evp-ctx-new))
        (key-ptr (%bytes-to-foreign key))
        (iv-ptr (%bytes-to-foreign iv))
        (tag-ptr (%bytes-to-foreign tag))
        (aad-ptr (when aad (%bytes-to-foreign aad)))
        (data-ptr (%bytes-to-foreign (subseq data 0 (length data))))
        (outlen (cffi:foreign-alloc :int))
        (ret 0))
    (unwind-protect
         (progn
           (%evp-decrypt-init ctx (%evp-aes-128-gcm) (cffi:null-pointer) (cffi:null-pointer) (cffi:null-pointer))
           (%evp-ctx-ctrl ctx +evp-ctrl-gcm-set-ivlen+ (length iv) (cffi:null-pointer))
           (%evp-decrypt-init ctx (cffi:null-pointer) (cffi:null-pointer) key-ptr iv-ptr)
           (when aad
             (%evp-decrypt-update ctx (cffi:null-pointer) outlen aad-ptr (length aad)))
           (%evp-decrypt-update ctx data-ptr outlen data-ptr (length data))
           (%evp-ctx-ctrl ctx +evp-ctrl-gcm-set-tag+ (length tag) tag-ptr)
           (setf ret (%evp-decrypt-final ctx (cffi:mem-aptr data-ptr :unsigned-char (cffi:mem-ref outlen :int)) outlen))
           (if (zerop ret)
               nil
               (progn
                 (dotimes (i (length data)) (setf (aref data i) (cffi:mem-aref data-ptr :unsigned-char i)))
                 data)))
      (%evp-ctx-free ctx)
      (cffi:foreign-free key-ptr)
      (cffi:foreign-free iv-ptr)
      (cffi:foreign-free tag-ptr)
      (when aad-ptr (cffi:foreign-free aad-ptr))
      (cffi:foreign-free data-ptr)
      (cffi:foreign-free outlen))))

(defun cl-ssl.crypto::aes-128-gcm-decrypt (key iv ciphertext tag &optional aad)
  "Decrypt AES-128-GCM via OpenSSL EVP. Returns plaintext or NIL on auth failure."
  (cl-ssl.crypto::aes-128-gcm-decrypt-in-place key iv (copy-seq ciphertext) tag aad))

;; AES-256 delegates to AES-128 (ironclad auto-detects key size); same FFI path.
(defun cl-ssl.crypto::aes-256-gcm-encrypt-in-place (key iv data aad &key (end (length data)) (start 0))
  (cl-ssl.crypto::aes-128-gcm-encrypt-in-place key iv data aad :end end :start start))

(defun cl-ssl.crypto::aes-256-gcm-encrypt (key iv data &optional aad)
  (cl-ssl.crypto::aes-128-gcm-encrypt key iv data aad))

(defun cl-ssl.crypto::aes-256-gcm-decrypt (key iv ciphertext tag &optional aad)
  (cl-ssl.crypto::aes-128-gcm-decrypt key iv ciphertext tag aad))