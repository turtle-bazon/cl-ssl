(in-package #:cl-ssl.x509)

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

(defun parse-certificate (der-bytes)
  "Parse X.509 certificate from DER bytes."
  (let ((cert (make-x509-certificate)))
    ;; Parse outer SEQUENCE
    (let ((outer (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
      (unless outer
        (error "Invalid certificate: cannot parse outer sequence"))
      (let ((outer-children (cl-ssl.asn1:asn1-sequence outer)))
        (unless (>= (length outer-children) 3)
          (error "Invalid certificate: expected 3 elements in outer sequence"))
        ;; Store raw TBS for signature verification
        (let ((tbs-element (first outer-children)))
          (setf (x509-certificate-raw-tbs cert)
                (cl-ssl.asn1:asn1-element-value tbs-element))
          ;; Parse TBS Certificate children
          (let ((tbs-children (cl-ssl.asn1:asn1-sequence tbs-element)))
            (unless tbs-children
              (error "Invalid certificate: cannot parse TBS certificate"))
            ;; Version (optional, context-specific [0])
            (let ((remaining tbs-children))
              (when remaining
                (let ((first-child (first remaining)))
                  (when (and (eql (cl-ssl.asn1:asn1-tag-class (cl-ssl.asn1:asn1-element-tag first-child)) 2)
                             (= (cl-ssl.asn1:asn1-tag-number (cl-ssl.asn1:asn1-element-tag first-child)) 0))
                    ;; [0] EXPLICIT wrapper: parse inner INTEGER
                    (let ((inner (cl-ssl.asn1:parse-asn1
                                  (cl-ssl.asn1:asn1-element-value first-child) 0)))
                      (when inner
                        (setf (x509-certificate-version cert)
                              (1+ (cl-ssl.asn1:asn1-integer inner)))))
                    (pop remaining))))
              ;; Serial number
              (when remaining
                (setf (x509-certificate-serial-number cert)
                      (cl-ssl.asn1:asn1-integer (first remaining)))
                (pop remaining))
              ;; Signature algorithm
              (when remaining
                (setf (x509-certificate-signature-algorithm cert)
                      (parse-algorithm-identifier (first remaining)))
                (pop remaining))
              ;; Issuer
              (when remaining
                (setf (x509-certificate-issuer cert)
                      (parse-name (first remaining)))
                (pop remaining))
              ;; Validity
              (when remaining
                (let* ((validity (first remaining))
                       (validity-children (cl-ssl.asn1:asn1-sequence validity)))
                  (when validity-children
                    (setf (x509-certificate-not-before cert)
                          (parse-time (first validity-children)))
                    (when (second validity-children)
                      (setf (x509-certificate-not-after cert)
                            (parse-time (second validity-children)))))
                  (pop remaining)))
              ;; Subject
              (when remaining
                (setf (x509-certificate-subject cert)
                      (parse-name (first remaining)))
                (pop remaining))
              ;; Subject public key info
              (when remaining
                (setf (x509-certificate-public-key cert)
                      (parse-public-key-info (first remaining)))
                (pop remaining)))))))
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
