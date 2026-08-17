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

;;; Record-level encrypt/decrypt (AES-CBC + HMAC-SHA256)

(defun record-encrypt (cipher-suite write-state content-type data)
  "Encrypt data for TLS record. Returns encrypted payload."
  (let ((mac-key (cl-ssl.handshake:cipher-state-mac-key write-state))
        (enc-key (cl-ssl.handshake:cipher-state-encryption-key write-state))
        (iv (cl-ssl.handshake:cipher-state-iv write-state))
        (seq-num (or (cl-ssl.handshake:cipher-state-sequence-number write-state) 0)))
    (let ((mac (compute-record-mac mac-key seq-num content-type +tls-version-1-2+ data)))
      (let ((plaintext (concatenate '(vector (unsigned-byte 8)) data mac)))
        (let ((padded (pkcs7-pad plaintext 16)))
          (let ((encrypted (aes-128-cbc-encrypt enc-key iv padded)))
            (cl-ssl.handshake:increment-sequence-number write-state)
            encrypted))))))

(defun record-decrypt (cipher-suite read-state content-type data)
  "Decrypt TLS record payload. Returns decrypted data or NIL on error."
  (let ((mac-key (cl-ssl.handshake:cipher-state-mac-key read-state))
        (enc-key (cl-ssl.handshake:cipher-state-encryption-key read-state))
        (iv (cl-ssl.handshake:cipher-state-iv read-state))
        (seq-num (or (cl-ssl.handshake:cipher-state-sequence-number read-state) 0)))
    (handler-case
        (let ((decrypted (aes-128-cbc-decrypt enc-key iv data)))
          (let ((unpadded (pkcs7-unpad decrypted 16)))
            (when unpadded
              (let* ((data-len (- (length unpadded) 32)) ; SHA-256 = 32 bytes
                     (plain (subseq unpadded 0 data-len))
                     (received-mac (subseq unpadded data-len)))
                (let ((expected-mac (compute-record-mac mac-key seq-num content-type +tls-version-1-2+ plain)))
                  (when (equalp received-mac expected-mac)
                    (cl-ssl.handshake:increment-sequence-number read-state)
                    plain))))))
      (error () nil))))

;;; Cipher suite parameters

(defun cipher-suite-mac-key-length (suite)
  "Return MAC key length for cipher suite."
  (declare (ignore suite))
  32)  ; HMAC-SHA256

(defun cipher-suite-enc-key-length (suite)
  "Return encryption key length for cipher suite."
  (declare (ignore suite))
  16)  ; AES-128

(defun cipher-suite-iv-length (suite)
  "Return IV length for cipher suite."
  (declare (ignore suite))
  16)  ; AES block size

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
