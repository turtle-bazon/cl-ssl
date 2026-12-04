;;; certificate.lisp -- X.509 certificate creation (pure CL)

(in-package #:cl-ssl)

;;; ---- DER encoding primitives ----

(defun der-length-octets (len)
  (cond ((< len 128) (list len))
        (t (let ((bytes '()) (n len))
             (loop while (plusp n) do (push (logand n #xFF) bytes) (setf n (ash n -8)))
             (cons (logior #x80 (length bytes)) bytes)))))

(defun der-encode-integer (value)
  (let* ((bytes (if (zerop value) '(0)
                    (let ((result '()) (v (if (minusp value) (- value) value)))
                      (loop while (plusp v) do (push (logand v #xFF) result) (setf v (ash v -8)))
                      (when (logbitp 7 (car result)) (push 0 result))
                      result)))
         (content (coerce bytes '(vector (unsigned-byte 8)))))
    (concatenate 'vector (vector #x02)
                 (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                 content)))

(defun der-encode-oid (oid)
  ;; The first subidentifier is 40*first + second. It is arithmetic, not a
  ;; bitwise OR: 2.16 is 96, and (logior 80 16) is still 80 because 80
  ;; already has bit 16 set.
  (let ((bytes (list (+ (* (first oid) 40) (second oid)))))
    (dolist (component (cddr oid))
      (if (< component 128)
          (setf bytes (append bytes (list component)))
          (let ((tmp '()) (v component))
            (loop
              (push (logand v #x7F) tmp)
              (setf v (ash v -7))
              (when (zerop v) (return)))
            ;; tmp is MSB-first (push adds to front, so last push = first element)
            (loop for i from 0 below (1- (length tmp))
                  do (setf (nth i tmp) (logior (nth i tmp) #x80)))
            (setf bytes (append bytes tmp)))))
    (let ((content (coerce bytes '(vector (unsigned-byte 8)))))
      (concatenate 'vector (vector #x06)
                   (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                   content))))

(defun der-encode-sequence (contents)
  (let ((content (apply #'concatenate 'vector contents)))
    (concatenate 'vector (vector #x30)
                 (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                 content)))

(defun der-encode-set (contents)
  (let ((content (apply #'concatenate 'vector contents)))
    (concatenate 'vector (vector #x31)
                 (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                 content)))

(defun der-encode-octet-string (bytes)
  (let ((content (coerce bytes '(vector (unsigned-byte 8)))))
    (concatenate 'vector (vector #x04)
                 (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                 content)))

(defun der-encode-bit-string (bytes &optional (unused-bits 0))
  (let ((content (concatenate 'vector (vector unused-bits) (coerce bytes '(vector (unsigned-byte 8))))))
    (concatenate 'vector (vector #x03)
                 (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                 content)))

(defun der-encode-utf8-string (str)
  (let ((content (flexi-streams:string-to-octets str :external-format :utf-8)))
    (concatenate 'vector (vector #x0C)
                 (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                 content)))

(defun der-encode-null ()
  (vector #x05 #x00))

(defun der-encode-context-tag (tag content)
  (concatenate 'vector
               (vector (logior #xA0 (logand tag #x1F)))
               (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
               content))

(defun der-encode-utc-time (universal-time)
  (let* ((ut (or universal-time (get-universal-time)))
         (decoded (multiple-value-list (decode-universal-time ut 0)))
         (sec (first decoded))
         (minute (second decoded))
         (hour (third decoded))
         (day (fourth decoded))
         (month (fifth decoded))
         (year (sixth decoded))
         (time-str (format nil "~2,'0D~2,'0D~2,'0D~2,'0D~2,'0D~2,'0DZ"
                           (mod year 100) month day hour minute sec)))
    (let ((content (flexi-streams:string-to-octets time-str :external-format :ascii)))
      (concatenate 'vector (vector #x17)
                   (coerce (der-length-octets (length content)) '(vector (unsigned-byte 8)))
                   content))))

(defun der-encode-name (components)
  (der-encode-sequence
   (mapcar (lambda (pair)
             (der-encode-set
              (list (der-encode-sequence
                     (list (der-encode-oid (car pair))
                           (der-encode-utf8-string (cdr pair)))))))
           components)))

(defun der-encode-algorithm-identifier (oid &optional params)
  (if params
      (der-encode-sequence (list (der-encode-oid oid) params))
      (der-encode-sequence (list (der-encode-oid oid)))))

(defun der-encode-rsa-public-key (n e)
  (der-encode-sequence (list (der-encode-integer n) (der-encode-integer e))))

(defun der-encode-spki-rsa (pub-key-der)
  (der-encode-sequence
   (list (der-encode-algorithm-identifier '(1 2 840 113549 1 1 1) (der-encode-null))
         (der-encode-bit-string pub-key-der))))

(defun der-encode-spki-ec (curve-oid point-bytes)
  (let ((algo (der-encode-sequence
               (list (der-encode-oid '(1 2 840 10045 2 1))
                     (der-encode-oid curve-oid))))
        (pub-key (der-encode-bit-string point-bytes)))
    (der-encode-sequence (list algo pub-key))))

(defun der-encode-spki-ed25519 (point-bytes)
  (let ((algo (der-encode-sequence (list (der-encode-oid '(1 3 101 112)))))
        (pub-key (der-encode-bit-string point-bytes)))
    (der-encode-sequence (list algo pub-key))))

(defun der-encode-spki-ml-dsa (oid pub-bytes)
  "SubjectPublicKeyInfo for an ML-DSA key. Parameters are absent (RFC 9881)."
  (der-encode-sequence
   (list (der-encode-algorithm-identifier oid)
         (der-encode-bit-string pub-bytes))))

(defun der-encode-tbs-certificate (serial issuer subject not-before not-after spki)
  (let ((version (der-encode-context-tag 0 (der-encode-integer 2)))
        (serial-enc (der-encode-integer serial))
        (sig-alg (der-encode-algorithm-identifier '(1 2 840 113549 1 1 11)))
        (issuer-enc (der-encode-name issuer))
        (validity (der-encode-sequence (list (der-encode-utc-time not-before)
                                            (der-encode-utc-time not-after))))
        (subject-enc (der-encode-name subject)))
    (der-encode-sequence
     (remove nil (list version serial-enc sig-alg issuer-enc validity subject-enc spki)))))

(defun der-encode-tbs-certificate-ec (serial issuer subject not-before not-after spki sig-oid)
  (let ((version (der-encode-context-tag 0 (der-encode-integer 2)))
        (serial-enc (der-encode-integer serial))
        (sig-alg (der-encode-algorithm-identifier sig-oid (der-encode-null)))
        (issuer-enc (der-encode-name issuer))
        (validity (der-encode-sequence (list (der-encode-utc-time not-before)
                                            (der-encode-utc-time not-after))))
        (subject-enc (der-encode-name subject)))
    (der-encode-sequence
     (remove nil (list version serial-enc sig-alg issuer-enc validity subject-enc spki)))))

(defun der-encode-tbs-certificate-ml-dsa (serial issuer subject not-before
                                          not-after spki sig-oid)
  "TBSCertificate for an ML-DSA signature. RFC 9881 says the AlgorithmIdentifier
parameters are absent, not NULL."
  (let ((version (der-encode-context-tag 0 (der-encode-integer 2)))
        (serial-enc (der-encode-integer serial))
        (sig-alg (der-encode-algorithm-identifier sig-oid))
        (issuer-enc (der-encode-name issuer))
        (validity (der-encode-sequence (list (der-encode-utc-time not-before)
                                             (der-encode-utc-time not-after))))
        (subject-enc (der-encode-name subject)))
    (der-encode-sequence
     (remove nil (list version serial-enc sig-alg issuer-enc validity
                       subject-enc spki)))))

(defun der-encode-certificate (tbs-bytes sig-alg-oid sig-bytes)
  (der-encode-sequence
   (list (coerce tbs-bytes '(vector (unsigned-byte 8)))
         (der-encode-algorithm-identifier sig-alg-oid)
         (der-encode-bit-string sig-bytes))))

(defun normalize-dn (subject)
  (mapcar (lambda (pair)
            (let ((oid (car pair)))
              (cons (cond ((stringp oid)
                           (cond ((string= oid "CN") '(2 5 4 3))
                                 ((string= oid "O") '(2 5 4 10))
                                 ((string= oid "OU") '(2 5 4 11))
                                 ((string= oid "C") '(2 5 4 6))
                                 ((string= oid "ST") '(2 5 4 8))
                                 ((string= oid "L") '(2 5 4 7))
                                 (t (error "Unknown OID name: ~A" oid))))
                    ((listp oid) oid)
                    (t oid))
                  (cdr pair))))
          subject))

(defun octets-to-integer (bytes)
  (let ((result 0))
    (loop for b across bytes do (setf result (logior (ash result 8) b)))
    result))

(defun rsa-pkcs1-v15-pad (digest key-size-bytes)
  (let* ((digest-info (concatenate 'vector
                                   #(#x30 #x31 #x30 #x0D #x06 #x09 #x60 #x86 #x48
                                     #x01 #x65 #x03 #x04 #x02 #x01 #x05 #x00 #x04 #x20)
                                   digest))
         (ps-len (- key-size-bytes (length digest-info) 3))
         (ps (make-array ps-len :element-type '(unsigned-byte 8) :initial-element #xFF))
         (block (make-array key-size-bytes :element-type '(unsigned-byte 8))))
    (setf (aref block 0) 0 (aref block 1) 1)
    (replace block ps :start1 2)
    (setf (aref block (+ 2 ps-len)) 0)
    (replace block digest-info :start1 (+ 3 ps-len))
    block))

(defun der-encode-ecdsa-sig (raw-sig)
  (let* ((half (/ (length raw-sig) 2))
         (r (subseq raw-sig 0 half))
         (s (subseq raw-sig half)))
    (der-encode-sequence
     (list (der-encode-integer (octets-to-integer r))
           (der-encode-integer (octets-to-integer s))))))

(defun make-self-signed-certificate (private-key subject &key
                                     (not-before (get-universal-time))
                                     (validity-days 365)
                                     (serial 1)
                                     public-key)
  "Create a self-signed X.509 certificate.
Supports RSA, ECDSA, Ed25519 and ML-DSA. ML-DSA needs PUBLIC-KEY, the matching
public key object or its raw bytes, because the private key does not carry the
expanded public key."
  (cond
    ((typep private-key 'ironclad-unsafe:rsa-private-key)
     (let* ((rsa-key private-key)
            (n (ironclad-unsafe:rsa-key-modulus rsa-key))
            (e (ironclad-unsafe:rsa-key-exponent rsa-key))
            (key-size (ceiling (integer-length n) 8))
            (pub-key-der (der-encode-rsa-public-key n e))
            (spki (der-encode-spki-rsa pub-key-der))
            (not-after (+ not-before (* validity-days 86400)))
            (subject-dn (normalize-dn subject))
            (issuer-dn subject-dn)
            (tbs (der-encode-tbs-certificate serial issuer-dn subject-dn not-before not-after spki))
            (tbs-bytes (coerce tbs '(vector (unsigned-byte 8))))
            (digest (cl-ssl.crypto:sha256 tbs-bytes))
            (padded (rsa-pkcs1-v15-pad digest key-size))
            (sig (ironclad-unsafe:sign-message rsa-key padded)))
       (der-encode-certificate tbs-bytes '(1 2 840 113549 1 1 11) sig)))
    ((or (typep private-key 'ironclad-unsafe:secp256r1-private-key)
         (typep private-key 'ironclad-unsafe:secp384r1-private-key)
         (typep private-key 'ironclad-unsafe:secp521r1-private-key))
     (let* ((curve (cond ((typep private-key 'ironclad-unsafe:secp256r1-private-key) :secp256r1)
                         ((typep private-key 'ironclad-unsafe:secp384r1-private-key) :secp384r1)
                         ((typep private-key 'ironclad-unsafe:secp521r1-private-key) :secp521r1)))
            (curve-oid (case curve (:secp256r1 '(1 2 840 10045 3 1 7)) (:secp384r1 '(1 3 132 0 34)) (:secp521r1 '(1 3 132 0 35))))
            (sig-oid (case curve (:secp256r1 '(1 2 840 10045 4 3 2)) (:secp384r1 '(1 2 840 10045 4 3 3)) (:secp521r1 '(1 2 840 10045 4 3 4))))
            (hash (case curve (:secp256r1 :sha256) (:secp384r1 :sha384) (:secp521r1 :sha512)))
            (pub-bytes (cond ((typep private-key 'ironclad-unsafe:secp256r1-private-key) (ironclad-unsafe:secp256r1-key-y private-key))
                             ((typep private-key 'ironclad-unsafe:secp384r1-private-key) (ironclad-unsafe:secp384r1-key-y private-key))
                             ((typep private-key 'ironclad-unsafe:secp521r1-private-key) (ironclad-unsafe:secp521r1-key-y private-key))))
            (spki (der-encode-spki-ec curve-oid pub-bytes))
            (not-after (+ not-before (* validity-days 86400)))
            (subject-dn (normalize-dn subject))
            (issuer-dn subject-dn)
            (tbs (der-encode-tbs-certificate-ec serial issuer-dn subject-dn not-before not-after spki sig-oid))
            (tbs-bytes (coerce tbs '(vector (unsigned-byte 8))))
            (raw-sig (ironclad-unsafe:sign-message private-key tbs-bytes :digest hash))
            (sig (der-encode-ecdsa-sig raw-sig)))
       (der-encode-certificate tbs-bytes sig-oid sig)))
    ((typep private-key 'ironclad-unsafe:ed25519-private-key)
     (let* ((pub-bytes (ironclad-unsafe:ed25519-public-key
                        (ironclad-unsafe:ed25519-key-x private-key)))
            (spki (der-encode-spki-ed25519 pub-bytes))
            (not-after (+ not-before (* validity-days 86400)))
            (subject-dn (normalize-dn subject))
            (issuer-dn subject-dn)
            (sig-oid '(1 3 101 112))
            (tbs (der-encode-tbs-certificate-ec serial issuer-dn subject-dn not-before not-after spki sig-oid))
            (tbs-bytes (coerce tbs '(vector (unsigned-byte 8))))
            (raw-sig (ironclad-unsafe:sign-message private-key tbs-bytes))
            (sig (coerce raw-sig '(vector (unsigned-byte 8)))))
       (der-encode-certificate tbs-bytes sig-oid sig)))
    ((or (typep private-key 'ironclad-unsafe::ml-dsa-44-private-key)
         (typep private-key 'ironclad-unsafe::ml-dsa-65-private-key)
         (typep private-key 'ironclad-unsafe::ml-dsa-87-private-key))
     (let* ((kind (cond ((typep private-key 'ironclad-unsafe::ml-dsa-44-private-key)
                         :ml-dsa-44)
                        ((typep private-key 'ironclad-unsafe::ml-dsa-87-private-key)
                         :ml-dsa-87)
                        (t :ml-dsa-65)))
            (oid (ecase kind
                   (:ml-dsa-44 cl-ssl.x509::*ml-dsa-44-oid*)
                   (:ml-dsa-65 cl-ssl.x509::*ml-dsa-65-oid*)
                   (:ml-dsa-87 cl-ssl.x509::*ml-dsa-87-oid*)))
            (pub-bytes
              (cond ((null public-key)
                     (error "ML-DSA certificate needs :PUBLIC-KEY"))
                    ((vectorp public-key) public-key)
                    (t (ironclad-unsafe:ml-dsa-key-bytes public-key))))
            (spki (der-encode-spki-ml-dsa oid pub-bytes))
            (not-after (+ not-before (* validity-days 86400)))
            (subject-dn (normalize-dn subject))
            (issuer-dn subject-dn)
            (tbs (der-encode-tbs-certificate-ml-dsa
                  serial issuer-dn subject-dn not-before not-after spki oid))
            (tbs-bytes (coerce tbs '(vector (unsigned-byte 8))))
            (sig (coerce (ironclad-unsafe:sign-message private-key tbs-bytes)
                         '(vector (unsigned-byte 8)))))
       (der-encode-certificate tbs-bytes oid sig)))
    (t (error "Unsupported key type: ~A" (type-of private-key)))))

(defun der-to-pem (der-bytes &optional (label "CERTIFICATE"))
  "Encode DER bytes as PEM."
  (let* ((der-bytes (coerce der-bytes '(vector (unsigned-byte 8))))
       (b64 (cl-base64:usb8-array-to-base64-string der-bytes))
         (lines (loop for i from 0 below (length b64) by 64
                      collect (subseq b64 i (min (+ i 64) (length b64))))))
    (format nil "-----BEGIN ~A-----~%~{~A~%~}-----END ~A-----~%"
            label lines label)))
;;; Transcript recompute helper (moved from main.lisp so it is available in
;;; FFI builds where main.lisp is skipped).
(defun tls13-recompute-transcript (hs-state)
  "Recompute transcript hash over all accumulated handshake messages."
  (when (and (boundp '+tls13-debug-transcript-path+)
             +tls13-debug-transcript-path+)
    (with-open-file (f +tls13-debug-transcript-path+
                       :element-type '(unsigned-byte 8)
                       :direction :output :if-exists :supersede)
      (write-sequence (cl-ssl.handshake::handshake-state-handshake-messages hs-state) f)))
  (let ((hash-type (cl-ssl.handshake::handshake-state-tls13-hash-type hs-state)))
    (setf (cl-ssl.handshake::handshake-state-tls13-transcript-hash hs-state)
          (ecase hash-type
            (:sha256 (cl-ssl.crypto:sha256
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state)))
            (:sha384 (cl-ssl.crypto:sha384
                      (cl-ssl.handshake::handshake-state-handshake-messages hs-state))))))
  hs-state)
