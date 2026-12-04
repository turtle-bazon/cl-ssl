;;; Encrypted Client Hello (RFC 9849)
;;;
;;; This file carries the pieces ECH needs before the handshake: the HPKE
;;; base mode from RFC 9180, the ECHConfig structures from DNS, the
;;; encrypted_client_hello extension payloads, and the accept-confirmation
;;; derivation.  The ClientHello construction itself lives in handshake.lisp,
;;; where the ordinary extension encoders already are.

(in-package #:cl-ssl.ech)

;;; ---------------------------------------------------------------------------
;;; Constants

(defconstant +ech-version+ #xfe0d)
(defconstant +ech-extension+ #xfe0d)
(defconstant +ech-outer-extensions-extension+ #xfd00)

(defconstant +hpke-kem-x25519-sha256+ #x0020)
(defconstant +hpke-kdf-hkdf-sha256+ #x0001)
(defconstant +hpke-kdf-hkdf-sha384+ #x0002)
(defconstant +hpke-aead-aes-128-gcm+ #x0001)
(defconstant +hpke-aead-aes-256-gcm+ #x0002)
(defconstant +hpke-aead-chacha20-poly1305+ #x0003)

(defconstant +hpke-mode-base+ 0)
(defconstant +hpke-x25519-secret-length+ 32)
(defconstant +ech-accept-confirmation-length+ 8)

;;; ---------------------------------------------------------------------------
;;; Small byte helpers

(defun %u8 (bytes pos)
  (aref bytes pos))

(defun %u16 (bytes pos)
  (logior (ash (aref bytes pos) 8) (aref bytes (1+ pos))))

(defun %u24 (bytes pos)
  (logior (ash (aref bytes pos) 16)
          (ash (aref bytes (1+ pos)) 8)
          (aref bytes (+ pos 2))))

(defun %check (bytes pos n what)
  (unless (<= 0 pos (- (length bytes) n))
    (error "ECH: truncated ~A at offset ~D" what pos)))

(defun %octets (&rest pieces)
  (apply #'concatenate '(vector (unsigned-byte 8)) pieces))

(defun %u16-octets (n)
  (vector (ldb (byte 8 8) n) (ldb (byte 8 0) n)))

(defun %read-vector8 (bytes pos what)
  (%check bytes pos 1 what)
  (let ((len (%u8 bytes pos)))
    (%check bytes (1+ pos) len what)
    (values (subseq bytes (1+ pos) (+ 1 pos len)) (+ 1 pos len))))

(defun %read-vector16 (bytes pos what)
  (%check bytes pos 2 what)
  (let ((len (%u16 bytes pos)))
    (%check bytes (+ pos 2) len what)
    (values (subseq bytes (+ pos 2) (+ 2 pos len)) (+ 2 pos len))))

(defun %vector16 (bytes)
  (%octets (%u16-octets (length bytes)) bytes))

(defun %vector8 (bytes)
  (%octets (vector (length bytes)) bytes))

;;; ---------------------------------------------------------------------------
;;; HPKE (RFC 9180), base mode with DHKEM(X25519, HKDF-SHA256)

(defun hpke-hash-type (kdf-id)
  (case kdf-id
    (#.+hpke-kdf-hkdf-sha256+ :sha256)
    (#.+hpke-kdf-hkdf-sha384+ :sha384)
    (otherwise nil)))

(defun hpke-aead-tag-length (aead-id)
  (case aead-id
    (#.+hpke-aead-aes-128-gcm+ 16)
    (#.+hpke-aead-aes-256-gcm+ 16)
    (#.+hpke-aead-chacha20-poly1305+ 16)
    (otherwise nil)))

(defun hpke-aead-key-length (aead-id)
  (case aead-id
    (#.+hpke-aead-aes-128-gcm+ 16)
    (#.+hpke-aead-aes-256-gcm+ 32)
    (#.+hpke-aead-chacha20-poly1305+ 32)
    (otherwise nil)))

(defun hpke-kem-suite-id (kem-id)
  (%octets (flexi-streams:string-to-octets "KEM" :external-format :ascii)
           (%u16-octets kem-id)))

(defun hpke-suite-id (kem-id kdf-id aead-id)
  (%octets (flexi-streams:string-to-octets "HPKE" :external-format :ascii)
           (%u16-octets kem-id)
           (%u16-octets kdf-id)
           (%u16-octets aead-id)))

(defun hpke-labeled-extract (salt label ikm suite-id hash-type)
  (let* ((hash-length (ecase hash-type (:sha256 32) (:sha384 48)))
         ;; RFC 5869 turns an absent salt into HashLen zero bytes.  Ironclad
         ;; refuses a zero-length HMAC key, and HMAC pads both forms to the
         ;; same block, so spell the RFC default out.
         (salt (if (zerop (length salt))
                   (make-array hash-length :element-type '(unsigned-byte 8)
                               :initial-element 0)
                   salt))
         (labeled-ikm (%octets (flexi-streams:string-to-octets "HPKE-v1"
                                                              :external-format :ascii)
                               suite-id
                               (flexi-streams:string-to-octets label
                                                               :external-format :ascii)
                               ikm)))
    (cl-ssl.crypto:hkdf-extract salt labeled-ikm hash-type)))

(defun hpke-labeled-expand (prk label info length suite-id hash-type)
  (let ((labeled-info (%octets (%u16-octets length)
                               (flexi-streams:string-to-octets "HPKE-v1"
                                                               :external-format :ascii)
                               suite-id
                               (flexi-streams:string-to-octets label
                                                               :external-format :ascii)
                               info)))
    (cl-ssl.crypto:hkdf-expand prk labeled-info length hash-type)))

(defun hpke-x25519-public-key (private-key)
  "The X25519 public key for PRIVATE-KEY, clamped as RFC 7748 requires."
  (let ((scalar (copy-seq private-key)))
    (setf (aref scalar 0) (logand (aref scalar 0) #xF8)
          (aref scalar 31) (logior (logand (aref scalar 31) #x7F) #x40))
    (ironclad-unsafe:curve25519-public-key scalar)))

(defun hpke-check-dh (dh)
  (when (every #'zerop dh)
    (error "ECH HPKE: all-zero X25519 shared secret"))
  dh)

(defun hpke-extract-and-expand (dh kem-context)
  (let* ((suite-id (hpke-kem-suite-id +hpke-kem-x25519-sha256+))
         (eae-prk (hpke-labeled-extract #() "eae_prk" dh suite-id :sha256)))
    (hpke-labeled-expand eae-prk "shared_secret" kem-context
                         +hpke-x25519-secret-length+ suite-id :sha256)))

(defun hpke-encap (recipient-public-key &key ephemeral-private-key)
  "Encap to RECIPIENT-PUBLIC-KEY.  Returns (VALUES shared-secret enc).  A
caller may supply EPHEMERAL-PRIVATE-KEY for deterministic tests."
  (unless (= (length recipient-public-key) +hpke-x25519-secret-length+)
    (error "ECH HPKE: recipient public key is ~D bytes, expected 32"
           (length recipient-public-key)))
  (multiple-value-bind (private-key public-key)
      (if ephemeral-private-key
          (values ephemeral-private-key
                  (hpke-x25519-public-key ephemeral-private-key))
          (cl-ssl.crypto:ecdh-generate-key :x25519))
    (let* ((dh (hpke-check-dh
                (cl-ssl.crypto:ecdh-agree private-key recipient-public-key
                                          :x25519)))
           (kem-context (%octets public-key recipient-public-key)))
      (values (hpke-extract-and-expand dh kem-context) public-key))))

(defun hpke-decap (enc recipient-private-key)
  "Decap ENC with RECIPIENT-PRIVATE-KEY, a raw X25519 scalar."
  (unless (= (length enc) +hpke-x25519-secret-length+)
    (error "ECH HPKE: encapsulated key is ~D bytes, expected 32"
           (length enc)))
  (let* ((public-key (hpke-x25519-public-key recipient-private-key))
         (dh (hpke-check-dh
              (cl-ssl.crypto:ecdh-agree recipient-private-key enc :x25519)))
         (kem-context (%octets enc public-key)))
    (hpke-extract-and-expand dh kem-context)))

(defstruct hpke-context
  key
  base-nonce
  exporter-secret
  (seq 0)
  kem-id
  kdf-id
  aead-id)

(defun hpke-key-schedule (shared-secret info kem-id kdf-id aead-id)
  "RFC 9180 Section 5.1, base mode (mode 0, empty PSK and PSK identity)."
  (let* ((hash-type (or (hpke-hash-type kdf-id)
                        (error "ECH HPKE: unsupported KDF ~D" kdf-id)))
         (key-length (or (hpke-aead-key-length aead-id)
                         (error "ECH HPKE: unsupported AEAD ~D" aead-id)))
         (hash-length (ecase hash-type (:sha256 32) (:sha384 48)))
         (suite-id (hpke-suite-id kem-id kdf-id aead-id))
         (psk-id-hash (hpke-labeled-extract #() "psk_id_hash" #() suite-id
                                            hash-type))
         (info-hash (hpke-labeled-extract #() "info_hash" info suite-id
                                          hash-type))
         (context (%octets (vector +hpke-mode-base+) psk-id-hash info-hash))
         (secret (hpke-labeled-extract shared-secret "secret" #() suite-id
                                       hash-type)))
    (make-hpke-context
     :key (hpke-labeled-expand secret "key" context key-length suite-id
                               hash-type)
     :base-nonce (hpke-labeled-expand secret "base_nonce" context 12 suite-id
                                      hash-type)
     :exporter-secret (hpke-labeled-expand secret "exp" context hash-length
                                           suite-id hash-type)
     :seq 0
     :kem-id kem-id
     :kdf-id kdf-id
     :aead-id aead-id)))

(defun hpke-setup-base-s (recipient-public-key info &key ephemeral-private-key
                                                   (kem-id +hpke-kem-x25519-sha256+)
                                                   (kdf-id +hpke-kdf-hkdf-sha256+)
                                                   (aead-id +hpke-aead-aes-128-gcm+))
  "SetupBaseS: returns (VALUES context enc)."
  (unless (= kem-id +hpke-kem-x25519-sha256+)
    (error "ECH HPKE: unsupported KEM ~D" kem-id))
  (multiple-value-bind (shared-secret enc)
      (hpke-encap recipient-public-key :ephemeral-private-key ephemeral-private-key)
    (values (hpke-key-schedule shared-secret info kem-id kdf-id aead-id)
            enc)))

(defun hpke-setup-base-r (enc recipient-private-key info
                          &key (kem-id +hpke-kem-x25519-sha256+)
                            (kdf-id +hpke-kdf-hkdf-sha256+)
                            (aead-id +hpke-aead-aes-128-gcm+))
  "SetupBaseR: returns the HPKE context."
  (unless (= kem-id +hpke-kem-x25519-sha256+)
    (error "ECH HPKE: unsupported KEM ~D" kem-id))
  (hpke-key-schedule (hpke-decap enc recipient-private-key) info
                     kem-id kdf-id aead-id))

(defun hpke-nonce (context)
  (let ((nonce (copy-seq (hpke-context-base-nonce context)))
        (seq (hpke-context-seq context)))
    (loop for i from (1- (length nonce)) downto 0
          for shift from 0 by 8
          while (< shift 64)
          do (setf (aref nonce i)
                   (logxor (aref nonce i) (ldb (byte 8 shift) seq))))
    nonce))

(defun hpke-increment-seq (context)
  (when (>= (hpke-context-seq context) (1- (ash 1 64)))
    (error "ECH HPKE: sequence number exhausted"))
  (incf (hpke-context-seq context)))

(defun hpke-seal (context aad plaintext)
  "Seal PLAINTEXT.  Returns ciphertext concatenated with the AEAD tag."
  (let* ((key (hpke-context-key context))
         (nonce (hpke-nonce context))
         (aead-id (hpke-context-aead-id context)))
    (multiple-value-bind (ciphertext tag)
        (case aead-id
          (#.+hpke-aead-aes-128-gcm+
           (cl-ssl.crypto:aes-128-gcm-encrypt key nonce plaintext aad))
          (#.+hpke-aead-aes-256-gcm+
           (cl-ssl.crypto:aes-256-gcm-encrypt key nonce plaintext aad))
          (#.+hpke-aead-chacha20-poly1305+
           (cl-ssl.crypto:chacha20-poly1305-aead-encrypt key nonce aad plaintext))
          (otherwise
           (error "ECH HPKE: unsupported AEAD ~D" aead-id)))
      (hpke-increment-seq context)
      (%octets ciphertext tag))))

(defun hpke-open (context aad ciphertext)
  "Open CIPHERTEXT, which carries its tag.  Signals on authentication failure."
  (let* ((key (hpke-context-key context))
         (nonce (hpke-nonce context))
         (aead-id (hpke-context-aead-id context))
         (tag-length (hpke-aead-tag-length aead-id))
         (ct (subseq ciphertext 0 (- (length ciphertext) tag-length)))
         (tag (subseq ciphertext (- (length ciphertext) tag-length)))
         (plaintext
           (case aead-id
             (#.+hpke-aead-aes-128-gcm+
              (cl-ssl.crypto:aes-128-gcm-decrypt key nonce ct tag aad))
             (#.+hpke-aead-aes-256-gcm+
              (cl-ssl.crypto:aes-256-gcm-decrypt key nonce ct tag aad))
             (#.+hpke-aead-chacha20-poly1305+
              (cl-ssl.crypto:chacha20-poly1305-aead-decrypt key nonce aad ct tag))
             (otherwise
              (error "ECH HPKE: unsupported AEAD ~D" aead-id)))))
    (unless plaintext
      (error "ECH HPKE: authentication failed"))
    (hpke-increment-seq context)
    plaintext))

(defun hpke-seal-single (recipient-public-key info aad plaintext
                         &key (kem-id +hpke-kem-x25519-sha256+)
                           (kdf-id +hpke-kdf-hkdf-sha256+)
                           (aead-id +hpke-aead-aes-128-gcm+))
  "One-shot seal.  Returns (VALUES ciphertext enc)."
  (multiple-value-bind (context enc)
      (hpke-setup-base-s recipient-public-key info
                         :kem-id kem-id :kdf-id kdf-id :aead-id aead-id)
    (values (hpke-seal context aad plaintext) enc)))

(defun hpke-open-single (enc recipient-private-key info aad ciphertext
                         &key (kem-id +hpke-kem-x25519-sha256+)
                           (kdf-id +hpke-kdf-hkdf-sha256+)
                           (aead-id +hpke-aead-aes-128-gcm+))
  (hpke-open (hpke-setup-base-r enc recipient-private-key info
                                :kem-id kem-id :kdf-id kdf-id
                                :aead-id aead-id)
             aad ciphertext))

;;; ---------------------------------------------------------------------------
;;; ECHConfig structures (RFC 9849 Section 4)

(defstruct ech-hpke-cipher-suite
  (kdf-id 0 :type (unsigned-byte 16))
  (aead-id 0 :type (unsigned-byte 16)))

(defstruct ech-hpke-key-config
  (config-id 0 :type (unsigned-byte 8))
  (kem-id 0 :type (unsigned-byte 16))
  (public-key #() :type (simple-array (unsigned-byte 8) (*)))
  (cipher-suites nil :type list))

(defstruct ech-config-contents
  (key-config nil)
  (maximum-name-length 0 :type (unsigned-byte 8))
  (public-name "" :type string)
  (extensions #() :type (simple-array (unsigned-byte 8) (*))))

(defstruct ech-config
  (version 0 :type (unsigned-byte 16))
  (contents nil))

(defun ech-hpke-cipher-suite-supported-p (suite)
  (and (hpke-hash-type (ech-hpke-cipher-suite-kdf-id suite))
       (hpke-aead-tag-length (ech-hpke-cipher-suite-aead-id suite))))

(defun %parse-ech-cipher-suites (bytes)
  (unless (zerop (mod (length bytes) 4))
    (error "ECH: cipher_suites length ~D is not a multiple of four"
           (length bytes)))
  (loop for pos from 0 below (length bytes) by 4
        collect (make-ech-hpke-cipher-suite
                 :kdf-id (%u16 bytes pos)
                 :aead-id (%u16 bytes (+ pos 2)))))

(defun %encode-ech-cipher-suites (suites)
  (%octets
   (apply #'concatenate '(vector (unsigned-byte 8))
          (mapcar (lambda (suite)
                    (%octets (%u16-octets (ech-hpke-cipher-suite-kdf-id suite))
                             (%u16-octets (ech-hpke-cipher-suite-aead-id suite))))
                  suites))))

(defun %parse-ech-config-contents (bytes)
  (let ((pos 0))
    (let ((config-id (%u8 bytes pos)))
      (incf pos)
      (let ((kem-id (%u16 bytes pos)))
        (incf pos 2)
        (multiple-value-bind (public-key next)
            (%read-vector16 bytes pos "ECH public_key")
          (setf pos next)
          (multiple-value-bind (suite-bytes next)
              (%read-vector16 bytes pos "ECH cipher_suites")
            (setf pos next)
            (let ((max-name (%u8 bytes pos)))
              (incf pos)
              (multiple-value-bind (public-name next)
                  (%read-vector8 bytes pos "ECH public_name")
                (setf pos next)
                (multiple-value-bind (extensions next)
                    (%read-vector16 bytes pos "ECH extensions")
                  (declare (ignore next))
                  (make-ech-config-contents
                   :key-config (make-ech-hpke-key-config
                                :config-id config-id
                                :kem-id kem-id
                                :public-key public-key
                                :cipher-suites (%parse-ech-cipher-suites suite-bytes))
                   :maximum-name-length max-name
                   :public-name (flexi-streams:octets-to-string
                                 public-name :external-format :ascii)
                   :extensions extensions))))))))))

(defun %ech-config-unsupported-mandatory-extension-p (contents)
  "True when CONTENTS carries a mandatory extension we do not understand.
The high bit of an ECHConfig extension type marks it mandatory."
  (let ((bytes (ech-config-contents-extensions contents))
        (pos 0))
    (loop while (< pos (length bytes))
          do (when (> (+ pos 4) (length bytes))
               (return-from %ech-config-unsupported-mandatory-extension-p t))
             (let ((type (%u16 bytes pos))
                   (len (%u16 bytes (+ pos 2))))
               (when (or (logbitp 15 type)
                         (> (+ pos 4 len) (length bytes)))
                 (return-from %ech-config-unsupported-mandatory-extension-p t))
               (incf pos (+ 4 len))))
    nil))

(defun parse-ech-config (bytes &optional (offset 0))
  "Parse one ECHConfig at OFFSET.  Returns (VALUES config next-offset) or
\(VALUES NIL next-offset) for a version this implementation does not know."
  (%check bytes offset 4 "ECHConfig header")
  (let* ((version (%u16 bytes offset))
         (length (%u16 bytes (+ offset 2)))
         (start (+ offset 4)))
    (%check bytes start length "ECHConfig contents")
    (if (= version +ech-version+)
        (let ((contents (%parse-ech-config-contents
                         (subseq bytes start (+ start length)))))
          (if (%ech-config-unsupported-mandatory-extension-p contents)
              (values nil (+ start length))
              (values (make-ech-config :version version :contents contents)
                      (+ start length))))
        (values nil (+ start length)))))

(defun parse-ech-config-list (bytes)
  "Parse an ECHConfigList.  Unknown versions and unusable configs are skipped."
  (%check bytes 0 2 "ECHConfigList")
  (let* ((length (%u16 bytes 0))
         (end (+ 2 length)))
    (%check bytes 2 length "ECHConfigList body")
    (let ((pos 2)
          (configs nil))
      (loop while (< pos end)
            do (multiple-value-bind (config next)
                   (parse-ech-config bytes pos)
                 (when config
                   (push config configs))
                 (when (<= next pos)
                   (error "ECH: ECHConfig made no progress"))
                 (setf pos next)))
      (nreverse configs))))

(defun serialize-ech-config-contents (contents)
  (let* ((key-config (ech-config-contents-key-config contents))
         (public-name (flexi-streams:string-to-octets
                       (ech-config-contents-public-name contents)
                       :external-format :ascii)))
    (%octets
     (vector (ech-hpke-key-config-config-id key-config))
     (%u16-octets (ech-hpke-key-config-kem-id key-config))
     (%vector16 (ech-hpke-key-config-public-key key-config))
     (%vector16 (%encode-ech-cipher-suites
                 (ech-hpke-key-config-cipher-suites key-config)))
     (vector (ech-config-contents-maximum-name-length contents))
     (%vector8 public-name)
     (%vector16 (ech-config-contents-extensions contents)))))

(defun serialize-ech-config (config)
  (let ((contents (serialize-ech-config-contents (ech-config-contents config))))
    (%octets (%u16-octets (ech-config-version config))
             (%u16-octets (length contents))
             contents)))

(defun serialize-ech-config-list (configs)
  (let ((body (%octets (apply #'concatenate '(vector (unsigned-byte 8))
                              (mapcar #'serialize-ech-config configs)))))
    (%octets (%u16-octets (length body)) body)))

(defun select-ech-config (configs)
  "Pick the first usable config.  Returns (VALUES config cipher-suite) or NIL."
  (dolist (config configs)
    (when (= (ech-config-version config) +ech-version+)
      (let* ((contents (ech-config-contents config))
             (key-config (ech-config-contents-key-config contents)))
        (when (= (ech-hpke-key-config-kem-id key-config)
                 +hpke-kem-x25519-sha256+)
          (dolist (suite (ech-hpke-key-config-cipher-suites key-config))
            (when (ech-hpke-cipher-suite-supported-p suite)
              (return-from select-ech-config
                (values config suite))))))))
  nil)

(defun ech-config-info (config)
  "\"tls ech\" || 0x00 || ECHConfig, the HPKE info for ECH."
  (%octets (flexi-streams:string-to-octets "tls ech" :external-format :ascii)
           (vector 0)
           (serialize-ech-config config)))

(defun generate-ech-config (public-name &key (maximum-name-length 0)
                                           (config-id nil))
  "Generate an ECHConfig and its X25519 private key.
Returns (VALUES CONFIG PRIVATE-KEY).  The private key is a raw 32-byte X25519
scalar for the server side; publish the serialized config in DNS."
  (multiple-value-bind (private-key public-key)
      (cl-ssl.crypto:ecdh-generate-key :x25519)
    (let* ((suite (make-ech-hpke-cipher-suite
                   :kdf-id +hpke-kdf-hkdf-sha256+
                   :aead-id +hpke-aead-aes-128-gcm+))
           (config-id (or config-id
                          (aref (cl-ssl.crypto:generate-random-bytes 1) 0)))
           (config (make-ech-config
                    :version +ech-version+
                    :contents (make-ech-config-contents
                               :key-config (make-ech-hpke-key-config
                                            :config-id config-id
                                            :kem-id +hpke-kem-x25519-sha256+
                                            :public-key public-key
                                            :cipher-suites (list suite))
                               :maximum-name-length maximum-name-length
                               :public-name public-name
                               :extensions (make-array
                                            0 :element-type '(unsigned-byte 8))))))
      (values config private-key))))

;;; ---------------------------------------------------------------------------
;;; encrypted_client_hello extension payloads

(defun encode-ech-outer-extension-data (cipher-suite config-id enc payload)
  "The outer ClientHello encrypted_client_hello extension data."
  (%octets (vector 0)
           (%u16-octets (ech-hpke-cipher-suite-kdf-id cipher-suite))
           (%u16-octets (ech-hpke-cipher-suite-aead-id cipher-suite))
           (vector config-id)
           (%vector16 enc)
           (%vector16 payload)))

(defun encode-ech-inner-extension-data ()
  "The inner ClientHello encrypted_client_hello extension data: just the
inner variant tag."
  (vector 1))

(defun decode-ech-outer-extension-data (bytes)
  "Decode an outer ECH extension.  Returns a plist, or :INNER for the inner
marker.  Used by tests and by a server that wants to decrypt the payload."
  (%check bytes 0 1 "ECH extension")
  (let ((type (%u8 bytes 0)))
    (if (= type 1)
        :inner
        (let ((pos 1))
          (%check bytes pos 4 "ECH extension cipher suite")
          (let ((suite (make-ech-hpke-cipher-suite
                        :kdf-id (%u16 bytes pos)
                        :aead-id (%u16 bytes (+ pos 2)))))
            (incf pos 4)
            (let ((config-id (%u8 bytes pos)))
              (incf pos)
              (multiple-value-bind (enc next)
                  (%read-vector16 bytes pos "ECH enc")
                (setf pos next)
                (multiple-value-bind (payload next)
                    (%read-vector16 bytes pos "ECH payload")
                  (declare (ignore next))
                  (list :type :outer
                        :cipher-suite suite
                        :config-id config-id
                        :enc enc
                        :payload payload)))))))))

;;; ---------------------------------------------------------------------------
;;; Padding and accept confirmation

(defun ech-padding-length (encoded-length maximum-name-length server-name-length)
  "RFC 9849 Section 6.1.3 padding, in bytes, for an already encoded
ClientHelloInner body.  SERVER-NAME-LENGTH is zero when no SNI was sent."
  (let* ((sni-padding (if (zerop server-name-length)
                          (+ maximum-name-length 9)
                          (max 0 (- maximum-name-length server-name-length))))
         (after-sni (+ encoded-length sni-padding))
         (round-padding (- 31 (mod (1- after-sni) 32))))
    (+ sni-padding round-padding)))

(defun ech-accept-confirmation (inner-random transcript-hash hash-type)
  "The RFC 9849 Section 7.2 accept_confirmation value."
  (let* ((hash-length (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-length :element-type '(unsigned-byte 8)
                            :initial-element 0))
         (prk (cl-ssl.crypto:hkdf-extract zeros inner-random hash-type)))
    (cl-ssl.crypto:tls13-expand-secret
     prk "ech accept confirmation" transcript-hash hash-type
     +ech-accept-confirmation-length+)))

(defun ech-hrr-accept-confirmation (inner-random transcript-hash hash-type)
  "The RFC 9849 Section 7.2.1 hrr_accept_confirmation value."
  (let* ((hash-length (ecase hash-type (:sha256 32) (:sha384 48)))
         (zeros (make-array hash-length :element-type '(unsigned-byte 8)
                            :initial-element 0))
         (prk (cl-ssl.crypto:hkdf-extract zeros inner-random hash-type)))
    (cl-ssl.crypto:tls13-expand-secret
     prk "hrr ech accept confirmation" transcript-hash hash-type
     +ech-accept-confirmation-length+)))

;;; ---------------------------------------------------------------------------
;;; OpenSSL ECH PEM files
;;;
;;; "openssl ech" writes a PKCS#8 X25519 private key and an ECHConfig in one
;;; PEM file.  The pure-Lisp backend reads the same files as the FFI backend
;;; so server configuration is backend-neutral.

(defun %pem-blocks (bytes)
  "Return (LABEL . DER) for every PEM block in BYTES."
  (let ((text (flexi-streams:octets-to-string bytes :external-format :utf-8))
        (position 0)
        (blocks nil))
    (loop
      (let ((begin (search "-----BEGIN " text :start2 position)))
        (unless begin (return (nreverse blocks)))
        (let* ((label-start (+ begin 11))
               (label-end (search "-----" text :start2 label-start)))
          (unless label-end (return (nreverse blocks)))
          (let* ((label (subseq text label-start label-end))
                 (body-start (position #\Newline text :start label-end))
                 (end-marker (format nil "-----END ~A-----" label))
                 (body-end (and body-start
                                (search end-marker text :start2 body-start))))
            (unless (and body-start body-end)
              (return (nreverse blocks)))
            (let ((base64 (remove-if
                           (lambda (c)
                             (member c '(#\Space #\Tab #\Newline #\Return)))
                           (subseq text (1+ body-start) body-end))))
              (push (cons label
                          (cl-base64:base64-string-to-usb8-array base64))
                    blocks)
              (setf position (+ body-end (length end-marker))))))))))

(defun parse-ech-key-pem (bytes)
  "Parse an OpenSSL ECH PEM file.
Returns (VALUES ECH-CONFIG X25519-PRIVATE-KEY), or NIL when either block is
missing."
  (let ((config nil)
        (private-key nil))
    (dolist (block (%pem-blocks bytes))
      (cond
        ((string= (car block) "ECHCONFIG")
         (let ((configs (parse-ech-config-list (cdr block))))
           (when configs
             (setf config (first configs)))))
        ((string= (car block) "PRIVATE KEY")
         (let* ((parsed (cl-ssl.x509:parse-pkcs8-private-key (cdr block)))
                (key (getf parsed :private-key-bytes)))
           (when key
             ;; RFC 8410 wraps the 32-byte X25519 scalar in an OCTET STRING.
             (setf private-key
                   (cond ((and (= (length key) 34)
                               (= (aref key 0) 4)
                               (= (aref key 1) 32))
                          (subseq key 2 34))
                         ((= (length key) 32) key)
                         (t nil))))))))
    (when (and config private-key)
      (values config private-key))))

(defun parse-ech-key-file (path)
  "Read PATH as an OpenSSL ECH PEM file.
Returns (VALUES ECH-CONFIG X25519-PRIVATE-KEY)."
  (with-open-file (stream path :element-type '(unsigned-byte 8))
    (let ((bytes (make-array (file-length stream)
                             :element-type '(unsigned-byte 8))))
      (read-sequence bytes stream)
      (parse-ech-key-pem bytes))))

(defun %write-pem-block (stream label bytes)
  (let ((b64 (cl-base64:usb8-array-to-base64-string bytes)))
    (format stream "-----BEGIN ~A-----~%" label)
    (loop for start from 0 below (length b64) by 64
          do (format stream "~A~%" (subseq b64 start (min (+ start 64)
                                                          (length b64)))))
    (format stream "-----END ~A-----~%" label)))

(defun write-ech-key-pem (config private-key path)
  "Write CONFIG and its 32-byte X25519 PRIVATE-KEY as an OpenSSL ECH PEM."
  (unless (= (length private-key) +hpke-x25519-secret-length+)
    (error "ECH private key is ~D bytes, expected 32" (length private-key)))
  (let ((pkcs8 (concatenate
                '(vector (unsigned-byte 8))
                (vector #x30 #x2e #x02 #x01 #x00
                        #x30 #x05 #x06 #x03 #x2b #x65 #x6e
                        #x04 #x22 #x04 #x20)
                private-key)))
    (with-open-file (stream path :direction :output
                                 :if-exists :supersede
                                 :element-type '(unsigned-byte 8))
      (let ((text (with-output-to-string (out)
                    (%write-pem-block out "PRIVATE KEY" pkcs8)
                    (%write-pem-block out "ECHCONFIG"
                                      (serialize-ech-config-list
                                       (list config))))))
        (write-sequence (flexi-streams:string-to-octets
                         text :external-format :ascii)
                        stream)))))
