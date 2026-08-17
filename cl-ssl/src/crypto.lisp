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

;;; AES-CBC operations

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

;;; AES-GCM operations (RFC 5288)

(defun ghash (h data)
  "Compute GHASH(H, X) over data split into 16-byte blocks."
  (let ((y (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0))
        (tmp (make-array 16 :element-type '(unsigned-byte 8)))
        (len (length data))
        (blocks (ceiling (length data) 16)))
    (dotimes (i blocks)
      (let ((start (* i 16)))
        (dotimes (j 16)
          (when (< (+ start j) len)
            (setf (aref y j) (logxor (aref y j) (aref data (+ start j)))))))
      (gcm-multiply-to y h tmp)
      (replace y tmp))
    y))

(defun read-u64be (vec offset)
  "Read a64-bit big-endian integer from VEC at OFFSET."
  (logior (ash (aref vec offset) 56) (ash (aref vec (+ offset 1)) 48)
          (ash (aref vec (+ offset 2)) 40) (ash (aref vec (+ offset 3)) 32)
          (ash (aref vec (+ offset 4)) 24) (ash (aref vec (+ offset 5)) 16)
          (ash (aref vec (+ offset 6)) 8)  (aref vec (+ offset 7))))

(defun gcm-multiply (x h)
  "Multiply X by H in GF(2^128) — 64-bit right-shift-and-reduce."
  (let ((x0 (read-u64be x 0)) (x1 (read-u64be x 8))
        (v0 (read-u64be h 0)) (v1 (read-u64be h 8))
        (z0 0) (z1 0))
    (flet ((step-gf (bit)
             (when bit (setf z0 (logxor z0 v0) z1 (logxor z1 v1)))
             (let ((carry (logand v1 1)))
               (setf v1 (logior (ash v1 -1) (ash (logand v0 1) 63))
                     v0 (ash v0 -1))
               (when (= carry 1)
                 (setf v0 (logxor v0 #xE100000000000000))))))
      (dotimes (i 64) (step-gf (logbitp (- 63 i) x0)))
      (dotimes (i 64) (step-gf (logbitp (- 63 i) x1))))
    (let ((result (make-array 16 :element-type '(unsigned-byte 8))))
      (write-u64-be result 0 z0)
      (write-u64-be result 8 z1)
      result)))

(defun gcm-multiply-to (x h result)
  "Multiply X by H in GF(2^128), write to RESULT (avoids allocation)."
  (declare (optimize (speed 3) (safety 0)))
  (let ((x0 (read-u64be x 0)) (x1 (read-u64be x 8))
        (v0 (read-u64be h 0)) (v1 (read-u64be h 8))
        (z0 0) (z1 0))
    (flet ((step-gf (bit)
             (when bit (setf z0 (logxor z0 v0) z1 (logxor z1 v1)))
             (let ((carry (logand v1 1)))
               (setf v1 (logior (ash v1 -1) (ash (logand v0 1) 63))
                     v0 (ash v0 -1))
               (when (= carry 1)
                 (setf v0 (logxor v0 #xE100000000000000))))))
      (dotimes (i 64) (step-gf (logbitp (- 63 i) x0)))
      (dotimes (i 64) (step-gf (logbitp (- 63 i) x1))))
    (write-u64-be result 0 z0)
    (write-u64-be result 8 z1)))

(defun compute-aes-ecb-block (key block)
  "Encrypt a single 16-byte block with AES-ECB."
  (let ((cipher (ironclad:make-cipher :aes :mode :ecb :key key))
        (out (copy-seq block)))
    (ironclad:encrypt-in-place cipher out)
    out))

(defun write-u64-be (buf offset value)
  "Write a 64-bit big-endian value to BUF at OFFSET."
  (dotimes (i 8)
    (setf (aref buf (+ offset i)) (logand (ash value (* (- 7 i) 8)) #xFF))))

(defun build-ghash-length-block (aad-len ct-len)
  "Build the 16-byte GHASH length block: len(AAD) in bits || len(CT) in bits."
  (let ((result (make-array 16 :element-type '(unsigned-byte 8))))
    (write-u64-be result 0 (* aad-len 8))
    (write-u64-be result 8 (* ct-len 8))
    result))

(defun build-ghash-input (aad ciphertext)
  "Build GHASH input: AAD || ciphertext || length-block."
  (let* ((aad-len (length (or aad #())))
         (ct-len (length ciphertext))
         (result (make-array (+ aad-len ct-len 16) :element-type '(unsigned-byte 8)))
         (pos 0))
    (when aad (replace result aad :start1 pos) (incf pos aad-len))
    (replace result ciphertext :start1 pos) (incf pos ct-len)
    (replace result (build-ghash-length-block aad-len ct-len) :start1 pos)
    result))

(defun gcm-compute-tag (key h j0 aad ciphertext)
  "Compute GCM authentication tag."
  (let ((ghash-input (build-ghash-input aad ciphertext)))
    (let ((g (ghash h ghash-input))
          (enc-j0 (compute-aes-ecb-block key j0))
          (tag (make-array 16 :element-type '(unsigned-byte 8))))
      (dotimes (i 16)
        (setf (aref tag i) (logxor (aref g i) (aref enc-j0 i))))
      tag)))

(defun make-gcm-j0 (iv)
  "Build J0 block from 12-byte IV: iv || 0x00000001."
  (let ((j0 (make-array 16 :element-type '(unsigned-byte 8))))
    (replace j0 iv)
    (setf (aref j0 15) 1)
    j0))

(defun aes-128-gcm-encrypt (key iv data &optional aad)
  "Encrypt data with AES-128-GCM. Returns (values ciphertext tag).
IV should be 12 bytes. AAD is additional authenticated data (may be NIL).
Ciphertext includes the 8-byte explicit nonce prepended."
  (let* ((h (compute-aes-ecb-block key (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
         (j0 (make-gcm-j0 iv))
         (j0-inc (incf-counter (copy-seq j0)))
         (cipher (ironclad:make-cipher :aes :mode :ctr :key key :initialization-vector j0-inc))
         (ciphertext (copy-seq data)))
    (ironclad:encrypt-in-place cipher ciphertext)
    (let ((tag (gcm-compute-tag key h j0 aad ciphertext)))
      (values ciphertext tag))))

(defun aes-128-gcm-decrypt (key iv ciphertext tag &optional aad)
  "Decrypt AES-128-GCM ciphertext. Returns plaintext or NIL on auth failure."
  (let* ((h (compute-aes-ecb-block key (make-array 16 :element-type '(unsigned-byte 8) :initial-element 0)))
         (j0 (make-gcm-j0 iv))
         (expected-tag (gcm-compute-tag key h j0 aad ciphertext)))
    (unless (equalp tag expected-tag)
      (return-from aes-128-gcm-decrypt nil))
    (let* ((j0-inc (incf-counter (copy-seq j0)))
           (cipher (ironclad:make-cipher :aes :mode :ctr :key key :initialization-vector j0-inc))
           (plaintext (copy-seq ciphertext)))
      (ironclad:decrypt-in-place cipher plaintext)
      plaintext)))

(defun incf-counter (block)
  "Increment a 16-byte big-endian counter block."
  (loop for i from 15 downto 0
        do (let ((val (1+ (aref block i))))
             (setf (aref block i) (logand val #xFF))
             (when (< val 256) (return-from incf-counter block)))
        finally (return block)))

;;; PKCS#7 padding (RFC 5246 Section 6.2.3.2)

(defun pkcs7-pad (data block-size)
  "Apply PKCS#7 padding to DATA to multiple of BLOCK-SIZE."
  (let* ((pad-val (- block-size (mod (length data) block-size)))
         (result (make-array (+ (length data) pad-val)
                             :element-type '(unsigned-byte 8))))
    (replace result data)
    (fill result pad-val :start (length data))
    result))

(defun pkcs7-unpad (data block-size)
  "Remove PKCS#7 padding. Returns unpadded data or NIL on invalid padding."
  (when (and (>= (length data) block-size)
             (plusp (aref data (1- (length data)))))
    (let ((pad-val (aref data (1- (length data)))))
      (when (and (<= pad-val block-size)
                 (>= (length data) pad-val))
        (let ((valid t))
          (loop for i from (- (length data) pad-val) below (length data)
                do (unless (= (aref data i) pad-val)
                     (setf valid nil)))
          (when valid
            (subseq data 0 (- (length data) pad-val))))))))

;;; TLS 1.2 PRF (RFC 5246 Section 5)

(defun p-hash (secret seed output-length &optional (hash-type :sha256))
  "P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) || ...
A(0) = seed, A(i) = HMAC_hash(secret, A(i-1))"
  (let ((result (make-array output-length :element-type '(unsigned-byte 8) :initial-element 0))
        (pos 0))
    (let ((a (copy-seq seed)))
      (loop while (< pos output-length) do
        (setf a (hmac-sha256 secret a))
        (let ((h (hmac-sha256 secret (concatenate '(vector (unsigned-byte 8)) a seed))))
          (let ((copy-len (min (- output-length pos) (length h))))
            (replace result h :start1 pos :end2 copy-len)
            (incf pos copy-len)))))
    result))

(defun tls-prf (secret label seed output-length &optional (hash-type :sha256))
  "TLS PRF(secret, label, seed) = P_hash(secret, label + seed).
For TLS 1.2, secret is used whole (no split) with SHA-256."
  (let ((label+seed (concatenate '(vector (unsigned-byte 8))
                                  (flexi-streams:string-to-octets label :external-format :utf-8)
                                  seed)))
    (p-hash secret label+seed output-length hash-type)))

;;; Master secret derivation (RFC 5246 Section 8.1)

(defun compute-master-secret (pre-master-secret client-random server-random)
  "Derive 48-byte master secret from pre-master secret and randoms."
  (let ((seed (concatenate '(vector (unsigned-byte 8)) client-random server-random)))
    (tls-prf pre-master-secret "master secret" seed 48)))

;;; Key expansion (RFC 5246 Section 6.3)

(defun key-expansion (master-secret client-random server-random
                      mac-key-len enc-key-len iv-len)
  "Derive key material from master secret.
Returns (values client-mac-key server-mac-key client-key server-key client-iv server-iv)."
  (let* ((seed (concatenate '(vector (unsigned-byte 8)) server-random client-random))
         (total (+ (* 2 mac-key-len) (* 2 enc-key-len) (* 2 iv-len)))
         (material (tls-prf master-secret "key expansion" seed total))
         (pos 0))
    (flet ((extract (len)
             (let ((result (make-array len :element-type '(unsigned-byte 8))))
               (replace result material :start1 0 :start2 pos :end2 (+ pos len))
               (incf pos len)
               result)))
      (values (extract mac-key-len)   ; client MAC key
              (extract mac-key-len)   ; server MAC key
              (extract enc-key-len)   ; client encryption key
              (extract enc-key-len)   ; server encryption key
              (extract iv-len)        ; client IV
              (extract iv-len)))))    ; server IV

;;; Record-level MAC (RFC 5246 Section 6.2.3.1)

(defun compute-record-mac (mac-key seq-num content-type version data)
  "Compute HMAC over TLS record: seq_num || content_type || version || length || payload."
  (let ((seq-bytes (encode-sequence-number seq-num))
        (len-bytes (make-array 2 :element-type '(unsigned-byte 8))))
    (setf (aref len-bytes 0) (logand (ash (length data) -8) #xFF))
    (setf (aref len-bytes 1) (logand (length data) #xFF))
    (let ((mac-input (concatenate '(vector (unsigned-byte 8))
                                   seq-bytes
                                   (vector content-type)
                                   (vector (logand (ash version -8) #xFF)
                                           (logand version #xFF))
                                   len-bytes
                                   data)))
      (hmac-sha256 mac-key mac-input))))

;;; Record-level encrypt/decrypt (dispatches on cipher suite)

(defun gcm-cipher-suite-p (suite)
  "Return T if SUITE is a GCM cipher suite."
  (member suite '(#xC02B #xC02C #xC02F #xC030)))

(defun build-gcm-aad (content-type data)
  "Build AAD for TLS 1.2 GCM: content-type || version || length."
  (let ((aad (make-array 5 :element-type '(unsigned-byte 8)))
        (len-bytes (make-array 2 :element-type '(unsigned-byte 8))))
    (setf (aref aad 0) content-type)
    (setf (aref aad 1) #x03) (setf (aref aad 2) #x03)
    (setf (aref len-bytes 0) (logand (ash (length data) -8) #xFF))
    (setf (aref len-bytes 1) (logand (length data) #xFF))
    (replace aad len-bytes :start1 3)
    aad))

(defun build-gcm-nonce (seq-num iv)
  "Build 12-byte GCM nonce from sequence number and base IV."
  (let ((explicit-nonce (make-array 8 :element-type '(unsigned-byte 8)))
        (nonce (make-array 12 :element-type '(unsigned-byte 8))))
    (dotimes (i 8)
      (setf (aref explicit-nonce (- 7 i))
            (logand (ash seq-num (* (- i) 8)) #xFF)))
    (replace nonce explicit-nonce)
    (replace nonce iv :start1 8 :end2 4)
    nonce))

(defun record-encrypt-gcm (enc-key iv seq-num content-type data)
  "Encrypt using AES-GCM."
  (let ((nonce (build-gcm-nonce seq-num iv))
        (aad (build-gcm-aad content-type data)))
    (multiple-value-bind (ciphertext tag)
        (aes-128-gcm-encrypt enc-key nonce data aad)
      (let ((result (make-array (+ 8 (length ciphertext) 16)
                                :element-type '(unsigned-byte 8))))
        (dotimes (i 8)
          (setf (aref result i) (logand (ash seq-num (* (- 7 i) 8)) #xFF)))
        (replace result ciphertext :start1 8)
        (replace result tag :start1 (+ 8 (length ciphertext)))
        result))))

(defun record-encrypt-cbc (enc-key iv mac-key seq-num content-type data)
  "Encrypt using AES-CBC + HMAC-SHA256."
  (let ((mac (compute-record-mac mac-key seq-num content-type +tls-version-1-2+ data)))
    (let ((plaintext (concatenate '(vector (unsigned-byte 8)) data mac)))
      (let ((padded (pkcs7-pad plaintext 16)))
        (aes-128-cbc-encrypt enc-key iv padded)))))

(defun record-encrypt (cipher-suite write-state content-type data)
  "Encrypt data for TLS record. Returns encrypted payload."
  (let ((enc-key (cl-ssl.handshake:cipher-state-encryption-key write-state))
        (iv (cl-ssl.handshake:cipher-state-iv write-state))
        (seq-num (or (cl-ssl.handshake:cipher-state-sequence-number write-state) 0)))
    (let ((result (if (gcm-cipher-suite-p cipher-suite)
                      (record-encrypt-gcm enc-key iv seq-num content-type data)
                      (record-encrypt-cbc enc-key iv
                                          (cl-ssl.handshake:cipher-state-mac-key write-state)
                                          seq-num content-type data))))
      (cl-ssl.handshake:increment-sequence-number write-state)
      result)))

(defun record-decrypt-gcm (enc-key iv seq-num content-type data)
  "Decrypt using AES-GCM."
  (let ((nonce (build-gcm-nonce seq-num iv))
        (ciphertext (subseq data 8 (- (length data) 16)))
        (tag (subseq data (- (length data) 16))))
    (let ((aad (build-gcm-aad content-type ciphertext)))
      (aes-128-gcm-decrypt enc-key nonce ciphertext tag aad))))

(defun record-decrypt-cbc (enc-key iv mac-key seq-num content-type data)
  "Decrypt using AES-CBC + HMAC-SHA256."
  (let ((decrypted (aes-128-cbc-decrypt enc-key iv data)))
    (let ((unpadded (pkcs7-unpad decrypted 16)))
      (when unpadded
        (let* ((data-len (- (length unpadded) 32))
               (plain (subseq unpadded 0 data-len))
               (received-mac (subseq unpadded data-len)))
          (let ((expected-mac (compute-record-mac mac-key seq-num content-type +tls-version-1-2+ plain)))
            (when (equalp received-mac expected-mac)
              plain)))))))

(defun record-decrypt (cipher-suite read-state content-type data)
  "Decrypt TLS record payload. Returns decrypted data or NIL on error."
  (let ((enc-key (cl-ssl.handshake:cipher-state-encryption-key read-state))
        (iv (cl-ssl.handshake:cipher-state-iv read-state))
        (seq-num (or (cl-ssl.handshake:cipher-state-sequence-number read-state) 0)))
    (handler-case
        (let ((result (if (gcm-cipher-suite-p cipher-suite)
                          (record-decrypt-gcm enc-key iv seq-num content-type data)
                          (record-decrypt-cbc enc-key iv
                                              (cl-ssl.handshake:cipher-state-mac-key read-state)
                                              seq-num content-type data))))
          (when result
            (cl-ssl.handshake:increment-sequence-number read-state)
            result))
      (error () nil))))

;;; Cipher suite parameters

(defun cipher-suite-mac-key-length (suite)
  "Return MAC key length for cipher suite. 0 for GCM suites."
  (if (gcm-cipher-suite-p suite) 0 32))

(defun cipher-suite-enc-key-length (suite)
  "Return encryption key length for cipher suite."
  (if (member suite '(#xC030 #xC02C)) 32 16)) ; 256-bit suites

(defun cipher-suite-iv-length (suite)
  "Return IV length for cipher suite. 12 for GCM, 16 for CBC."
  (if (gcm-cipher-suite-p suite) 12 16))

(defun derive-cipher-states (suite master-secret client-random server-random)
  "Derive read and write cipher states from master secret.
Returns (values write-state read-state)."
  (multiple-value-bind (client-mac server-mac client-key server-key client-iv server-iv)
      (key-expansion master-secret client-random server-random
                      (cipher-suite-mac-key-length suite)
                      (cipher-suite-enc-key-length suite)
                      (cipher-suite-iv-length suite))
    (let ((write-state (cl-ssl.handshake::make-cipher-state
                         :mac-key client-mac
                         :encryption-key client-key
                         :iv client-iv
                         :sequence-number 0))
          (read-state (cl-ssl.handshake::make-cipher-state
                        :mac-key server-mac
                        :encryption-key server-key
                        :iv server-iv
                        :sequence-number 0)))
      (values write-state read-state))))

;;; Finished message (RFC 5246 Section 7.4.9)

(defun compute-verify-data (master-secret label handshake-messages)
  "Compute Finished verify_data: PRF(master_secret, label, Hash(handshake_messages))."
  (let ((hash (sha256 handshake-messages)))
    (tls-prf master-secret label hash 12)))

;;; ECDH operations

(defun ecdh-generate-key (curve)
  "Generate ECDH key pair. Returns (values private-key-x public-key-bytes)."
  (let* ((x (ironclad:random-data 32))
         (pub (ironclad:secp256r1-public-key x)))
    (values x pub)))

(defun ecdh-agree (private-key-x peer-public-key-bytes &optional (curve :secp256r1))
  "Compute ECDH shared secret. PRIVATE-KEY-X is raw scalar bytes. PEER-PUBLIC-KEY-BYTES is 65-byte uncompressed point."
  (let* ((s (ironclad:ec-decode-scalar curve private-key-x))
         (p (ironclad:ec-decode-point curve peer-public-key-bytes))
         (shared (ironclad:ec-scalar-mult p s)))
    (ironclad:ec-encode-point shared)))

;;; ECDSA signing (for ServerKeyExchange, RFC 5246 Section 4.7)

(defun sign-ecdsa (private-key-x data &optional (curve :secp256r1))
  "Sign DATA with ECDSA using private key. Returns (values r s) as byte vectors."
  (let* ((hash (sha256 data))
         (key (ironclad:make-private-key curve :x private-key-x))
         (sig (ironclad:sign-message key hash)))
    (let ((destructured (ironclad:destructure-signature curve sig)))
      (values (getf destructured :r)
              (getf destructured :s)))))

(defun verify-ecdsa (public-key-bytes data r s &optional (curve :secp256r1))
  "Verify ECDSA signature on DATA using public key."
  (let* ((hash (sha256 data))
         (pub (ironclad:make-public-key curve :y public-key-bytes))
         (sig (ironclad:make-signature curve :r r :s s)))
    (ironclad:verify-signature pub hash sig)))

(defun encode-ecdsa-signature (r s)
  "Encode ECDSA signature as raw TLS Signature body (no outer length prefix)."
  (let* ((r-len (length r))
         (s-len (length s))
         (total (+ 2 r-len 2 s-len))
         (result (make-array total :element-type '(unsigned-byte 8)))
         (pos 0))
    ;; r integer
    (setf (aref result pos) (logand (ash r-len -8) #xFF)) (incf pos)
    (setf (aref result pos) (logand r-len #xFF)) (incf pos)
    (replace result r :start1 pos) (incf pos r-len)
    ;; s integer
    (setf (aref result pos) (logand (ash s-len -8) #xFF)) (incf pos)
    (setf (aref result pos) (logand s-len #xFF)) (incf pos)
    (replace result s :start1 pos)
    result))

(defun decode-ecdsa-signature (sig-bytes)
  "Decode raw ECDSA signature (r || s integers) to (values r s)."
  (let ((pos 0))
    ;; r integer
    (let ((r-len (logior (ash (aref sig-bytes pos) 8) (aref sig-bytes (1+ pos)))))
      (incf pos 2)
      (let ((r (make-array r-len :element-type '(unsigned-byte 8))))
        (replace r sig-bytes :start1 0 :start2 pos :end2 (+ pos r-len))
        (incf pos r-len)
        ;; s integer
        (let ((s-len (logior (ash (aref sig-bytes pos) 8) (aref sig-bytes (1+ pos)))))
          (incf pos 2)
          (let ((s (make-array s-len :element-type '(unsigned-byte 8))))
            (replace s sig-bytes :start1 0 :start2 pos :end2 (+ pos s-len))
            (values r s)))))))

(defun make-signed-server-key-exchange (private-key-x client-random server-random ecdh-params)
  "Create ServerKeyExchange with signature over client_random + server_random + params."
  (let ((data-to-sign (concatenate '(vector (unsigned-byte 8))
                                    client-random server-random ecdh-params)))
    (multiple-value-bind (r s)
        (sign-ecdsa private-key-x data-to-sign)
      (let ((sig-bytes (encode-ecdsa-signature r s)))
        ;; ServerKeyExchange payload: params + hash_algorithm(1) + signature(2+len)
        (let ((result (make-array (+ (length ecdh-params) 1 2 (length sig-bytes))
                                  :element-type '(unsigned-byte 8)))
              (pos 0))
          ;; ECDH parameters (curve type + named curve + public key)
          (replace result ecdh-params :start1 pos) (incf pos (length ecdh-params))
          ;; Hash algorithm (SHA-256 = 4)
          (setf (aref result pos) #x04) (incf pos)
          ;; Signature length
          (setf (aref result pos) (logand (ash (length sig-bytes) -8) #xFF)) (incf pos)
          (setf (aref result pos) (logand (length sig-bytes) #xFF)) (incf pos)
          ;; Signature
          (replace result sig-bytes :start1 pos)
          result)))))

(defun verify-server-key-exchange-signature (server-pub-key client-random server-random ske-payload)
  "Verify ServerKeyExchange signature. Returns T if valid."
  (let ((pos 0))
    ;; Parse ECDH params: curve_type(1) + named_curve(2) + key_len(1) + key
    (let ((curve-type (aref ske-payload pos)))
      (incf pos)
      (let ((named-curve (logior (ash (aref ske-payload pos) 8)
                                  (aref ske-payload (1+ pos)))))
        (incf pos 2)
        (let ((key-len (aref ske-payload pos)))
          (incf pos)
          (let ((ecdh-params (subseq ske-payload 0 (+ 1 2 1 key-len))))
            (incf pos key-len)
            ;; Hash algorithm
            (let ((hash-algo (aref ske-payload pos)))
              (incf pos)
              ;; Signature
              (let ((sig-len (logior (ash (aref ske-payload pos) 8)
                                      (aref ske-payload (1+ pos)))))
                (incf pos 2)
                (let ((sig-bytes (subseq ske-payload pos (+ pos sig-len))))
                  ;; Parse signature
                  (multiple-value-bind (r s)
                      (decode-ecdsa-signature sig-bytes)
                    ;; Verify
                    (let ((data-to-verify (concatenate '(vector (unsigned-byte 8))
                                                        client-random server-random ecdh-params)))
                      (verify-ecdsa server-pub-key data-to-verify r s))))))))))))
