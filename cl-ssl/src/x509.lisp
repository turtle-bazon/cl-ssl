(in-package #:cl-ssl.x509)

;;; PEM decoding (RFC 7468)

(defun pem-decode (bytes)
  "Decode PEM bytes to DER. If not PEM, return bytes unchanged."
  (format t "DEBUG pem-decode: input-len=~A type=~A~%" (length bytes) (type-of bytes))
  (force-output)
  (let ((text (flexi-streams:octets-to-string bytes :external-format :utf-8)))
    (format t "DEBUG pem-decode: text-len=~A~%" (length text))
    (force-output)
    (let ((start (search "-----BEGIN" text)))
      (unless start (return-from pem-decode bytes))
      (let ((end (search "-----END" text :start2 start)))
        (unless end (return-from pem-decode bytes))
        (let ((body-start (position #\Newline text :start start)))
          (unless body-start (return-from pem-decode bytes))
          (incf body-start)
          (let ((body-end (or (search "-----END" text :start2 body-start) end)))
            (format t "DEBUG pem-decode: start=~A end=~A body-start=~A body-end=~A~%"
                    start end body-start body-end)
            (force-output)
            (let ((base64-chars (remove-if #'(lambda (c) (member c '(#\Space #\Tab #\Newline #\Return)))
                                            (subseq text body-start body-end))))
              (format t "DEBUG pem-decode: base64-len=~A~%" (length base64-chars))
              (force-output)
              (cl-base64:base64-string-to-usb8-array base64-chars))))))))

;;; X.509 certificate parsing (RFC 5280)

(defstruct x509-certificate
  version
  serial-number
  signature-algorithm
  issuer
  subject
  not-before
  not-after
  public-key
  signature
  raw-tbs)

;;; Algorithm OIDs
(defvar *rsa-encryption-oid* '(1 2 840 113549 1 1 1))
(defvar *sha256-with-rsa-encryption-oid* '(1 2 840 113549 1 1 11))
(defvar *sha384-with-rsa-encryption-oid* '(1 2 840 113549 1 1 12))
(defvar *sha512-with-rsa-encryption-oid* '(1 2 840 113549 1 1 13))
(defvar *ec-public-key-oid* '(1 2 840 10045 2 1))
(defvar *ecdsa-with-sha256-oid* '(1 2 840 10045 4 3 2))
(defvar *ecdsa-with-sha384-oid* '(1 2 840 10045 4 3 3))

;;; Named curves
(defvar *nist-p256-oid* '(1 2 840 10045 3 1 7))
(defvar *nist-p384-oid* '(1 3 132 0 34))
(defvar *nist-p521-oid* '(1 3 132 0 35))

(defun parse-tbs-version (child)
  "Parse TBS version from [0] EXPLICIT wrapper. Returns version integer or NIL."
  (when (and (eql (cl-ssl.asn1:asn1-tag-class (cl-ssl.asn1:asn1-element-tag child)) 2)
             (= (cl-ssl.asn1:asn1-tag-number (cl-ssl.asn1:asn1-element-tag child)) 0))
    (let ((inner (cl-ssl.asn1:parse-asn1 (cl-ssl.asn1:asn1-element-value child) 0)))
      (when inner (1+ (cl-ssl.asn1:asn1-integer inner))))))

(defun parse-tbs-validity (element cert)
  "Parse validity (not-before, not-after) from TBS element."
  (let ((children (cl-ssl.asn1:asn1-sequence element)))
    (when children
      (setf (x509-certificate-not-before cert) (parse-time (first children)))
      (when (second children)
        (setf (x509-certificate-not-after cert) (parse-time (second children)))))))

(defun parse-tbs-fields (tbs-children cert)
  "Parse remaining TBS fields: serial, sig-alg, issuer, validity, subject, pubkey."
  (let ((remaining tbs-children))
    (when remaining
      (let ((ver (parse-tbs-version (first remaining))))
        (when ver (setf (x509-certificate-version cert) ver))
        (pop remaining)))
    (when remaining
      (setf (x509-certificate-serial-number cert) (cl-ssl.asn1:asn1-integer (first remaining)))
      (pop remaining))
    (when remaining
      (setf (x509-certificate-signature-algorithm cert)
            (parse-algorithm-identifier (first remaining)))
      (pop remaining))
    (when remaining
      (setf (x509-certificate-issuer cert) (parse-name (first remaining)))
      (pop remaining))
    (when remaining
      (parse-tbs-validity (first remaining) cert)
      (pop remaining))
    (when remaining
      (setf (x509-certificate-subject cert) (parse-name (first remaining)))
      (pop remaining))
    (when remaining
      (setf (x509-certificate-public-key cert) (parse-public-key-info (first remaining))))))

(defun parse-certificate (der-bytes)
  "Parse X.509 certificate from DER bytes."
  (let ((cert (make-x509-certificate)))
    (let ((outer (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
      (unless outer (error "Invalid certificate: cannot parse outer sequence"))
      (let ((outer-children (cl-ssl.asn1:asn1-sequence outer)))
        (unless (>= (length outer-children) 3)
          (error "Invalid certificate: expected 3 elements in outer sequence"))
        (setf (x509-certificate-raw-tbs cert)
              (cl-ssl.asn1:asn1-element-value (first outer-children)))
        (let ((tbs-children (cl-ssl.asn1:asn1-sequence (first outer-children))))
          (unless tbs-children
            (error "Invalid certificate: cannot parse TBS certificate"))
          (parse-tbs-fields tbs-children cert))))
    cert))

(defun parse-algorithm-identifier (element)
  "Parse algorithm identifier sequence."
  (let ((children (cl-ssl.asn1:asn1-sequence element)))
    (when children
      (list :algorithm (cl-ssl.asn1:asn1-object-identifier (first children))
            :parameters (when (second children)
                          (cl-ssl.asn1:asn1-element-value (second children)))))))

(defun parse-name (element)
  "Parse X.500 Name from ASN.1 sequence."
  (let ((children (cl-ssl.asn1:asn1-sequence element))
        (result nil))
    (dolist (rdn children)
      (let ((rdn-children (cl-ssl.asn1:asn1-set rdn)))
        (dolist (attr rdn-children)
          (let ((attr-children (cl-ssl.asn1:asn1-sequence attr)))
            (when (>= (length attr-children) 2)
              (let ((oid (cl-ssl.asn1:asn1-object-identifier (first attr-children)))
                    (value (cl-ssl.asn1:asn1-octet-string (second attr-children))))
                (push (cons oid (map 'string #'code-char value)) result)))))))
    (nreverse result)))

(defun parse-time (element)
  "Parse X.509 time (UTCTime or GeneralizedTime)."
  (let ((tag-number (cl-ssl.asn1:asn1-tag-number (cl-ssl.asn1:asn1-element-tag element))))
    (case tag-number
      (#x17 (cl-ssl.asn1:asn1-utc-time element))
      (#x18 (cl-ssl.asn1:asn1-generalized-time element))
      (otherwise (cl-ssl.asn1:asn1-utc-time element)))))

(defun parse-public-key-info (element)
  "Parse SubjectPublicKeyInfo."
  (let ((children (cl-ssl.asn1:asn1-sequence element)))
    (format t "DEBUG parse-pubkey: children=~A~%" (length children))
    (force-output)
    (when (>= (length children) 2)
      (let ((algorithm (parse-algorithm-identifier (first children)))
            (public-key (cl-ssl.asn1:asn1-bit-string (second children))))
        (list :algorithm algorithm
              :key-bytes public-key)))))

(defun get-signature-bytes (certificate)
  "Get signature bytes from certificate (after TBS, algorithm, before end)."
  ;; Re-parse the raw DER to find signature
  ;; The signature is the third element in the top-level SEQUENCE
  (let* ((tbs-length (+ 2  ;; SEQUENCE tag + length
                        (length (x509-certificate-raw-tbs certificate))))
         (sig-alg-start tbs-length)
         (sig-alg (cl-ssl.asn1:parse-asn1 
                   (x509-certificate-raw-tbs certificate) 0))
         ;; Actually need to re-parse from original DER
         ;; For now, return the raw-tbs for verification
         )
    ;; The signature is in the original DER after TBS and algorithm
    ;; We need to store the full DER in the certificate
    nil))

(defun algorithm-name (alg-oid)
  "Get algorithm name from OID."
  (cond
    ((equal alg-oid *rsa-encryption-oid*) :rsa)
    ((equal alg-oid *sha256-with-rsa-encryption-oid*) :sha256-rsa)
    ((equal alg-oid *sha384-with-rsa-encryption-oid*) :sha384-rsa)
    ((equal alg-oid *sha512-with-rsa-encryption-oid*) :sha512-rsa)
    ((equal alg-oid *ec-public-key-oid*) :ec)
    ((equal alg-oid *ecdsa-with-sha256-oid*) :ecdsa-sha256)
    ((equal alg-oid *ecdsa-with-sha384-oid*) :ecdsa-sha384)
    (t :unknown)))
