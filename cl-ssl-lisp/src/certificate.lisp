;;; certificate.lisp -- X.509 certificate creation (pure CL)
;;;
;;; Builds self-signed certificates. RSA-SHA256 only for now.

(in-package #:cl-ssl)

;;; ---- DER encoding primitives ----

(defun der-length-octets (len)
  (cond
    ((< len 128) (list len))
    (t (let ((bytes '()) (n len))
         (loop while (plusp n) do (push (logand n #xFF) bytes) (setf n (ash n -8)))
         (cons (logior #x80 (length bytes)) (nreverse bytes))))))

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
  (let ((bytes (list (logior (* (first oid) 40) (second oid)))))
    (dolist (component (cddr oid))
      (if (< component 128)
          (push component bytes)
          (let ((tmp '()) (v component))
            (push (logand v #x7F) tmp) (setf v (ash v -7))
            (loop while (plusp v) do (push (logior #x80 (logand v #x7F)) tmp) (setf v (ash v -7)))
            (setf bytes (append bytes (nreverse tmp))))))
    (let ((content (coerce (nreverse bytes) '(vector (unsigned-byte 8)))))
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
               (vector (logior #x80 (logand tag #x1F)))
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
                   content)))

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

(defun der-encode-subject-public-key-info (algo-oid key-bytes)
  (let ((algo (der-encode-algorithm-identifier algo-oid (der-encode-null)))
        (pub-key (der-encode-bit-string key-bytes)))
    (der-encode-sequence (list algo pub-key))))

(defun der-encode-tbs-certificate (serial issuer subject not-before not-after spki)
  (let ((version (der-encode-context-tag 0 (der-encode-integer 2)))
        (serial-enc (der-encode-integer serial))
        (sig-alg (der-encode-algorithm-identifier '(1 2 840 113549 1 1 11)))
        (issuer-enc (der-encode-name issuer))
        (validity (der-encode-sequence (list (der-encode-utc-time not-before)
                                            (der-encode-utc-time not-after))))
        (subject-enc (der-encode-name subject))
        (extensions-enc nil))
    (der-encode-sequence
     (remove nil (list version serial-enc sig-alg issuer-enc validity subject-enc spki extensions-enc)))))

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

(defun rsa-pkcs1-v15-pad (digest key-size-bytes)
  (let* ((digest-info (concatenate 'vector
                                   #(#x30 #x31 #x30 #x0D #x06 #x09 #x60 #x86 #x48
                                     #x01 #x65 #x03 #x04 #x02 #x01 #x05 #x00 #x04 #x20)
                                   digest))
         (ps-len (- key-size-bytes (length digest-info) 3))
         (ps (make-array ps-len :element-type '(unsigned-byte 8) :initial-element #xFF))
         (block (make-array key-size-bytes :element-type '(unsigned-byte 8))))
    (setf (aref block 0) 0
          (aref block 1) 1)
    (replace block ps :start1 2)
    (setf (aref block (+ 2 ps-len)) 0)
    (replace block digest-info :start1 (+ 3 ps-len))
    block))

(defun make-self-signed-certificate (private-key subject &key
                                     (not-before (get-universal-time))
                                     (validity-days 365)
                                     (serial 1)
                                     (hash :sha256))
  "Create a self-signed X.509 certificate for PRIVATE-KEY (ironclad rsa-private-key).
SUBJECT is a list of (OID . value) pairs, e.g. '((\"CN\" . \"localhost\")).
Returns DER bytes."
  (declare (ignore hash))
  (let* ((rsa-key private-key)
         (n (ironclad-unsafe:rsa-key-modulus rsa-key))
         (e (ironclad-unsafe:rsa-key-exponent rsa-key))
         (key-size (ceiling (integer-length n) 8))
         (pub-key-der (der-encode-rsa-public-key n e))
         (spki (der-encode-subject-public-key-info '(1 2 840 113549 1 1 1) pub-key-der))
         (not-after (+ not-before (* validity-days 86400)))
         (subject-dn (normalize-dn subject))
         (issuer-dn subject-dn)
         (tbs (der-encode-tbs-certificate serial issuer-dn subject-dn
                                          not-before not-after spki))
         (tbs-bytes (coerce tbs '(vector (unsigned-byte 8))))
         (digest (cl-ssl.crypto:sha256 tbs-bytes))
         (padded (rsa-pkcs1-v15-pad digest key-size))
         (sig (ironclad-unsafe:sign-message rsa-key padded)))
    (der-encode-certificate tbs-bytes '(1 2 840 113549 1 1 11) sig)))

(defun der-to-pem (der-bytes &optional (label "CERTIFICATE"))
  "Encode DER bytes as PEM."
  (let* ((b64 (cl-base64:usb8-array-to-base64-string der-bytes))
         (lines (loop for i from 0 below (length b64) by 64
                      collect (subseq b64 i (min (+ i 64) (length b64))))))
    (format nil "-----BEGIN ~A-----~%~{~A~%~}-----END ~A-----~%"
            label lines label))))
