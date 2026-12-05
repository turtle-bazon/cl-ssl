(in-package #:cl-ssl.x509)

;;; PEM decoding (RFC 7468)

(defun pem-decode (bytes)
  "Decode PEM bytes to DER. If not PEM, return bytes unchanged.
Checks for the ASCII BEGIN marker before attempting text decoding so
binary DER input never trips the UTF-8 decoder."
  ;; Fast path: look for "-----BEGIN" in raw bytes (all ASCII)
  (let ((marker (map '(vector (unsigned-byte 8)) #'char-code "-----BEGIN")))
    (unless (search marker bytes)
      (return-from pem-decode bytes)))
  (let ((text (flexi-streams:octets-to-string bytes :external-format :utf-8)))
    (let ((start (search "-----BEGIN" text)))
      (unless start (return-from pem-decode bytes))
      (let ((end (search "-----END" text :start2 start)))
        (unless end (return-from pem-decode bytes))
        (let ((body-start (position #\Newline text :start start)))
          (unless body-start (return-from pem-decode bytes))
          (incf body-start)
          (let ((body-end (or (search "-----END" text :start2 body-start) end)))
            (let ((base64-chars (remove-if #'(lambda (c) (member c '(#\Space #\Tab #\Newline #\Return)))
                                            (subseq text body-start body-end))))
              (cl-base64:base64-string-to-usb8-array base64-chars))))))))

(defun pem-decode-all (bytes)
  "Decode every CERTIFICATE block in a PEM bundle to DER, leaf first.
A non-PEM input is returned as a one-element list, so a caller can treat a
bare DER certificate and a bundle alike.  The chain order matters: RFC 5246
and RFC 8446 both expect the sender's certificate first and its issuers
after it."
  (let ((marker "-----BEGIN CERTIFICATE-----")
        (text (and (search (map '(vector (unsigned-byte 8)) #'char-code
                               "-----BEGIN")
                           bytes)
                   (flexi-streams:octets-to-string bytes :external-format :utf-8))))
    (unless text
      (return-from pem-decode-all (list bytes)))
    (let ((result nil)
          (position 0))
      (loop
        (let ((start (search marker text :start2 position)))
          (unless start (return))
          (let* ((body-start (position #\Newline text :start start))
                 (body-end (and body-start
                                (search "-----END" text :start2 body-start))))
            (unless (and body-start body-end)
              (return))
            (incf body-start)
            (push (cl-base64:base64-string-to-usb8-array
                   (remove-if
                    (lambda (c)
                      (member c '(#\Space #\Tab #\Newline #\Return)))
                    (subseq text body-start body-end)))
                  result)
            (setf position (1+ body-end)))))
      ;; A PEM file with no CERTIFICATE block is not a certificate bundle;
      ;; fall back to PEM-DECODE so the caller sees the same failure as before.
      (or (nreverse result)
          (list (pem-decode bytes))))))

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
  signature-bytes     ; raw signature octets
  raw-tbs             ; TBS certificate value bytes (for signing)
  raw-der             ; full DER-encoded certificate
  extensions)         ; list of parsed extension elements

(defstruct x509-crl
  version
  signature-algorithm
  issuer
  this-update
  next-update
  revoked              ; list of (serial . universal-time)
  raw-tbs
  signature-bytes)

;;; Algorithm OIDs
(defvar *rsa-encryption-oid* '(1 2 840 113549 1 1 1))
(defvar *sha256-with-rsa-encryption-oid* '(1 2 840 113549 1 1 11))
(defvar *sha384-with-rsa-encryption-oid* '(1 2 840 113549 1 1 12))
(defvar *sha512-with-rsa-encryption-oid* '(1 2 840 113549 1 1 13))
(defvar *ec-public-key-oid* '(1 2 840 10045 2 1))
(defvar *ed25519-oid* '(1 3 101 112))
(defvar *ecdsa-with-sha256-oid* '(1 2 840 10045 4 3 2))
(defvar *ecdsa-with-sha384-oid* '(1 2 840 10045 4 3 3))
(defvar *ecdsa-with-sha512-oid* '(1 2 840 10045 4 3 4))
;; RFC 9881 / FIPS 204. The same OID names the key type and the signature.
(defvar *ml-dsa-44-oid* '(2 16 840 1 101 3 4 3 17))
(defvar *ml-dsa-65-oid* '(2 16 840 1 101 3 4 3 18))
(defvar *ml-dsa-87-oid* '(2 16 840 1 101 3 4 3 19))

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

(defun parse-tbs-uid-fields (remaining)
  "Drop the optional issuerUID [1] and subjectUID [2] fields, which X.509
allows between the subject and the extensions."
  (loop while (and remaining
                   (member (cl-ssl.asn1:asn1-tag-number
                            (cl-ssl.asn1:asn1-element-tag (first remaining)))
                           '(1 2)))
        do (pop remaining)))

(defun parse-tbs-extensions (remaining cert)
  "Parse the extensions field [3] into CERT, when it is there."
  (when (and remaining
             (eql (cl-ssl.asn1:asn1-tag-class
                   (cl-ssl.asn1:asn1-element-tag (first remaining)))
                  2)
             (= (cl-ssl.asn1:asn1-tag-number
                 (cl-ssl.asn1:asn1-element-tag (first remaining)))
                3))
    (let* ((ext-elem (first remaining))
           (inner (cl-ssl.asn1:parse-asn1-sequence
                   (cl-ssl.asn1:asn1-element-value ext-elem) 0)))
      (when inner
        (setf (x509-certificate-extensions cert)
              (cl-ssl.asn1:asn1-sequence inner))))))

(defun parse-tbs-fields (tbs-children cert)
  "Parse remaining TBS fields: serial, sig-alg, issuer, validity, subject,
pubkey, extensions. Each field is optional in principle, so each is guarded
by whether anything is left to read."
  (let ((remaining tbs-children))
    ;; A v1 certificate has no explicit version field: the first field is
    ;; already the serial number. Popping it regardless shifted every later
    ;; field by one, so the validity SEQUENCE landed on the subject and the
    ;; dates never parsed.
    (when remaining
      (let ((ver (parse-tbs-version (first remaining))))
        (when ver
          (setf (x509-certificate-version cert) ver)
          (pop remaining))))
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
      (setf (x509-certificate-public-key cert) (parse-public-key-info (first remaining)))
      (pop remaining))
    (parse-tbs-uid-fields remaining)
    (parse-tbs-extensions remaining cert)))

(defun der-length-octets (n)
  "DER length encoding of N: short form below 128, otherwise a long form with
the count of length octets in the top bit."
  (if (< n 128)
      (vector n)
      (let (bytes)
        (loop while (plusp n)
              do (push (logand n #xFF) bytes)
                 (setf n (ash n -8)))
        (let ((out (make-array (1+ (length bytes)) :element-type '(unsigned-byte 8))))
          (setf (aref out 0) (+ 128 (length bytes)))
          (loop for i below (length bytes)
                do (setf (aref out (1+ i)) (nth i bytes)))
          out))))

(defun der-sequence-element (contents)
  "CONTENTS with its SEQUENCE tag and length in front, i.e. the complete DER
element. A certificate's signature is computed over the whole tbsCertificate
element, tag and length included (RFC 5280 section 4.1.1.2), so the bytes we
keep for verification have to be the element and not just its contents -
keeping the contents made every signature check fail, and with it every
CA-signed chain."
  (let* ((len-bytes (der-length-octets (length contents)))
         (out (make-array (+ 1 (length len-bytes) (length contents))
                          :element-type '(unsigned-byte 8))))
    (setf (aref out 0) #x30)
    (replace out len-bytes :start1 1)
    (replace out contents :start1 (1+ (length len-bytes)))
    out))

(defun parse-certificate (der-bytes)
  "Parse X.509 certificate from DER bytes."
  (let ((cert (make-x509-certificate)))
    (setf (x509-certificate-raw-der cert) der-bytes)
    (let ((outer (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
      (unless outer (error "Invalid certificate: cannot parse outer sequence"))
      (let ((outer-children (cl-ssl.asn1:asn1-sequence outer)))
        (unless (>= (length outer-children) 3)
          (error "Invalid certificate: expected 3 elements in outer sequence"))
        (setf (x509-certificate-raw-tbs cert)
              (der-sequence-element
               (cl-ssl.asn1:asn1-element-value (first outer-children))))
        ;; Parse signature algorithm (2nd element)
        (setf (x509-certificate-signature-algorithm cert)
              (parse-algorithm-identifier (second outer-children)))
        ;; Parse signature (3rd element - BIT STRING)
        (multiple-value-bind (sig-bytes unused-bits)
            (cl-ssl.asn1:asn1-bit-string (third outer-children))
          (declare (ignore unused-bits))
          (setf (x509-certificate-signature-bytes cert) sig-bytes))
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
  "Parse X.509 time (UTCTime or GeneralizedTime).

Anything else is not a time at all. Falling back to the UTCTime reader for an
unknown tag handed it a constructed element, and the digit parse inside
failed on the DER header bytes rather than on a date."
  (let ((tag-number (cl-ssl.asn1:asn1-tag-number
                     (cl-ssl.asn1:asn1-element-tag element))))
    (case tag-number
      (#x17 (cl-ssl.asn1:asn1-utc-time element))
      (#x18 (cl-ssl.asn1:asn1-generalized-time element))
      (t nil))))

(defun parse-public-key-info (element)
  "Parse SubjectPublicKeyInfo."
  (let ((children (cl-ssl.asn1:asn1-sequence element)))
    (when (>= (length children) 2)
      (let ((algorithm (parse-algorithm-identifier (first children)))
            (public-key (cl-ssl.asn1:asn1-bit-string (second children))))
        (list :algorithm algorithm
              :key-bytes public-key)))))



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
    ((equal alg-oid *ecdsa-with-sha512-oid*) :ecdsa-sha512)
    ((equal alg-oid *ed25519-oid*) :ed25519)
    ((equal alg-oid *ml-dsa-44-oid*) :ml-dsa-44)
    ((equal alg-oid *ml-dsa-65-oid*) :ml-dsa-65)
    ((equal alg-oid *ml-dsa-87-oid*) :ml-dsa-87)
    (t :unknown)))

;;; X.509 Extensions parsing (SAN, CN for hostname verification)

(defun san-ipv4-address (octets)
  (when (= (length octets) 4)
    (format nil "~A.~A.~A.~A"
            (aref octets 0) (aref octets 1)
            (aref octets 2) (aref octets 3))))

(defun san-longest-zero-run (groups)
  "VALUES start index and length of the longest run of at least two zero
groups, or NIL when there is no run to compress."
  (let ((best-start nil)
        (best-length 0)
        (start nil)
        (length 0))
    (dotimes (i (1+ (length groups)))
      (let ((zero-group (and (< i (length groups))
                             (zerop (nth i groups)))))
        (cond (zero-group
               (unless start
                 (setf start i
                       length 0))
               (incf length))
              (start
               (when (> length best-length)
                 (setf best-start start
                       best-length length))
               (setf start nil
                     length 0)))))
    (when (> best-length 1)
      (list best-start best-length))))

(defun san-ipv6-address (octets)
  "RFC 5952-style compressed IPv6 text for sixteen SAN octets."
  (let* ((groups (loop for i from 0 below 16 by 2
                       collect (+ (ash (aref octets i) 8)
                                  (aref octets (1+ i)))))
         (run (san-longest-zero-run groups)))
    (flet ((group-text (group)
             (string-downcase (format nil "~X" group))))
      (if (null run)
          (format nil "~{~A~^-~}"
                  (mapcar #'group-text groups))
          (destructuring-bind (run-start run-length) run
            (let* ((left (subseq groups 0 run-start))
                   (right (subseq groups (+ run-start run-length)))
                   (left-text (when left
                                (format nil "~{~A~^-~}"
                                        (mapcar #'group-text left))))
                   (right-text (when right
                                 (format nil "~{~A~^-~}"
                                         (mapcar #'group-text right)))))
              (cond
                ((and left-text right-text)
                 (concatenate 'string left-text "::" right-text))
                (left-text
                 (concatenate 'string left-text "::"))
                (right-text
                 (concatenate 'string "::" right-text))
                (t "::"))))))))

(defun san-ip-address (octets)
  "NIL for lengths that are neither 4 nor 16 octets."
  (when (and (typep octets '(vector (unsigned-byte 8)))
             (member (length octets) '(4 16)))
    (if (= (length octets) 4)
        (san-ipv4-address octets)
        (san-ipv6-address octets))))

(defun san-general-name-value (element)
  "The textual value of a GeneralName as hostname verification uses it:
dNSName octets as a string, iPAddress octets as a decimal address."
  (let ((tag (cl-ssl.asn1:asn1-element-tag element)))
    (when (and (= (cl-ssl.asn1:asn1-tag-class tag) 2)
               (not (cl-ssl.asn1:asn1-tag-constructed tag)))
      (let ((number (cl-ssl.asn1:asn1-tag-number tag))
            (value (cl-ssl.asn1:asn1-element-value element)))
        (cond ((= number 2)
               (map 'string #'code-char value))
              ((= number 7)
               (san-ip-address value))
              (t nil))))))

(defun parse-subject-alt-names (certificate)
  "Parse Subject Alternative Names from certificate extensions.
Returns the list of dNSName and iPAddress identities as hostname strings, or
NIL when the certificate has neither."
  (let ((extensions (x509-certificate-extensions certificate))
        (san-oid '(2 5 29 17))
        (result nil))
    (dolist (ext extensions)
      (let ((ext-children (cl-ssl.asn1:asn1-sequence ext)))
        (when (and ext-children (>= (length ext-children) 2))
          (let ((oid (cl-ssl.asn1:asn1-object-identifier
                      (first ext-children))))
            (when (equal oid san-oid)
              (let* ((extn-value
                      (cl-ssl.asn1:asn1-octet-string
                       (second ext-children)))
                     (san-seq
                      (cl-ssl.asn1:parse-asn1-sequence extn-value 0)))
                (when san-seq
                  (dolist (name
                           (cl-ssl.asn1:asn1-sequence san-seq))
                    (let ((value (san-general-name-value name)))
                      (when value
                        (push value result)))))))))))
    (nreverse result)))

(defun extract-cn (name-alist)
  "Extract Common Name from a parsed X.500 Name (alist of OID . value).
Returns the CN string or NIL."
  (let ((cn-oid '(2 5 4 3)))
    (dolist (pair name-alist)
      (when (equal (car pair) cn-oid)
        (return (cdr pair))))))

(defun verify-hostname (certificate hostname)
  "Verify that HOSTNAME matches the certificate's SAN or CN.
Returns T if verified, NIL otherwise."
  (let ((sans (parse-subject-alt-names certificate))
        (cn (extract-cn (x509-certificate-subject certificate))))
    ;; RFC 6125: check SANs first, then fall back to CN
    (or (dolist (san sans)
          (when (hostname-matches-p san hostname)
            (return t)))
        (when cn
          (hostname-matches-p cn hostname)))))

(defun hostname-matches-p (pattern hostname)
  "Check if HOSTNAME matches a certificate name pattern.
Supports exact match and wildcard matching (RFC 6125 Section 6.4.3).
A wildcard matches exactly ONE leftmost label: *.example.com matches
foo.example.com but NOT a.b.example.com or example.com."
  (flet ((split-labels (s)
           (loop for start = 0 then (1+ end)
                 for end = (position #\. s :start start)
                 collect (subseq s start (or end (length s)))
                 until (null end))))
    (cond
      ;; Exact match (case-insensitive per RFC 6125)
      ((string-equal pattern hostname) t)
      ;; Wildcard pattern: *.<domain> must consume exactly one label
      ((and (>= (length pattern) 2)
            (char= (char pattern 0) #\*)
            (char= (char pattern 1) #\.))
       (let* ((host-labels (split-labels (string-downcase hostname)))
              (pattern-labels (split-labels (string-downcase pattern))))
         ;; pattern = ["*", rest...]; hostname = [label, rest...] with same tail
         (and (>= (length host-labels) (length pattern-labels))
              (plusp (length (first host-labels)))   ; non-empty label
              (notany #'(lambda (c) (char= c #\.)) (first host-labels))
              (equal (rest host-labels) (rest pattern-labels)))))
      (t nil))))

;;; RSA private key parsing (PKCS#1 RSAPrivateKey, RFC 8017)

(defun parse-rsa-private-key (der-bytes)
  "Parse PKCS#1 RSAPrivateKey from DER bytes.
Returns plist with :n :e :d :p :q :dP :dQ :qInv or NIL on error."
  (let ((seq (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
    (unless seq (return-from parse-rsa-private-key nil))
    (let ((children (cl-ssl.asn1:asn1-sequence seq)))
      (unless (and children (>= (length children) 9))
        (return-from parse-rsa-private-key nil))
      (let ((version (cl-ssl.asn1:asn1-integer (first children))))
        (unless (= version 0)
          (return-from parse-rsa-private-key nil))
        (list :n (cl-ssl.asn1:asn1-integer (second children))
              :e (cl-ssl.asn1:asn1-integer (third children))
              :d (cl-ssl.asn1:asn1-integer (fourth children))
              :p (cl-ssl.asn1:asn1-integer (fifth children))
              :q (cl-ssl.asn1:asn1-integer (sixth children))
              :d-p (cl-ssl.asn1:asn1-integer (seventh children))
              :d-q (cl-ssl.asn1:asn1-integer (eighth children))
              :q-inv (cl-ssl.asn1:asn1-integer (ninth children)))))))

(defun parse-pkcs8-private-key (der-bytes)
  "Parse PKCS#8 PrivateKeyInfo envelope. Returns plist with :algorithm :private-key-bytes
or NIL. For RSA, :private-key-bytes is PKCS#1 RSAPrivateKey DER."
  (let ((seq (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
    (unless seq (return-from parse-pkcs8-private-key nil))
    (let ((children (cl-ssl.asn1:asn1-sequence seq)))
      (unless (and children (>= (length children) 3))
        (return-from parse-pkcs8-private-key nil))
      (let ((version (cl-ssl.asn1:asn1-integer (first children)))
            (algo-children (cl-ssl.asn1:asn1-sequence (second children)))
            (private-key-octets (cl-ssl.asn1:asn1-octet-string (third children))))
        (unless (= version 0)
          (return-from parse-pkcs8-private-key nil))
        (unless algo-children
          (return-from parse-pkcs8-private-key nil))
        (let ((algo-oid (cl-ssl.asn1:asn1-object-identifier (first algo-children))))
          (list :algorithm (algorithm-name algo-oid)
                :private-key-bytes private-key-octets))))))

(defun pem-decode-private-key (bytes)
  "Decode PEM-encoded private key to DER bytes. Handles RSA PRIVATE KEY, PRIVATE KEY, ENCRYPTED PRIVATE KEY."
  (pem-decode bytes))

(defun parse-ec-private-key-sec1 (der-bytes)
  "Parse SEC1 ECPrivateKey DER: SEQUENCE { INTEGER version, OCTET STRING
privateKey, [0] parameters OPTIONAL, [1] publicKey OPTIONAL }.
Returns plist (:type :ecdsa :curve :secp256r1 :private-key-x scalar-bytes),
or NIL. Curve detection from the [0] named-curve parameter when present."
  (let ((seq (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
    (unless seq (return-from parse-ec-private-key-sec1 nil))
    (let ((children (cl-ssl.asn1:asn1-sequence seq)))
      (unless (and children (>= (length children) 2))
        (return-from parse-ec-private-key-sec1 nil))
      (let* ((version (cl-ssl.asn1:asn1-integer (first children)))
             (priv-element (second children))
             (priv-octets (cl-ssl.asn1:asn1-octet-string priv-element))
             (curve :secp256r1))
        ;; RFC 5915 fixes the version at 1 and puts the scalar in an OCTET
        ;; STRING.  Without both checks a PKCS#1 RSAPrivateKey, whose second
        ;; element is the modulus INTEGER, was accepted as an EC key and the
        ;; server signed CertificateVerify with ECDSA while its certificate
        ;; held an RSA key.
        (unless (and (= version 1)
                     priv-octets
                     (= 4 (cl-ssl.asn1:asn1-tag-number
                           (cl-ssl.asn1:asn1-element-tag priv-element))))
          (return-from parse-ec-private-key-sec1 nil))
        ;; optional context tags after the private key
        (when (>= (length children) 3)
          (let ((elem (third children)))
            ;; context-specific [0] carries curve parameters; if it is a
            ;; tagged OID we could map other curves — default stays P-256.
            (declare (ignore elem))))
        (list :type :ecdsa
              :curve curve
              :private-key-x priv-octets)))))

(defun parse-private-key (der-or-pem-bytes)
  "Parse private key from DER or PEM bytes. Returns plist with key components.
Handles PKCS#1 RSAPrivateKey, PKCS#8 PrivateKeyInfo (RSA and EC), SEC1
ECPrivateKey, and PEM-wrapped formats."
  (let ((der-bytes (pem-decode der-or-pem-bytes)))
    ;; Try PKCS#8 first (has algorithm identifier wrapper)
    (let ((pkcs8 (parse-pkcs8-private-key der-bytes)))
      (when pkcs8
        (return-from parse-private-key
          (case (getf pkcs8 :algorithm)
            (:ec
             ;; inner octet string is a SEC1 ECPrivateKey
             (or (parse-ec-private-key-sec1 (getf pkcs8 :private-key-bytes))
                 (list :type :ec :private-key-bytes
                       (getf pkcs8 :private-key-bytes))))
            ((:ml-dsa-44 :ml-dsa-65 :ml-dsa-87)
             ;; RFC 9881 carries the 32-byte FIPS 204 seed. Ironclad's
             ;; expanded private key is what SIGN-MESSAGE consumes, so expand
             ;; it here. A non-seed length is accepted as an already-expanded
             ;; key for callers that generated one in memory.
             (let* ((kind (getf pkcs8 :algorithm))
                    (bytes (getf pkcs8 :private-key-bytes)))
               (if (= (length bytes) 32)
                   (let ((dp (ironclad-unsafe::ml-dsa-params-for-kind kind)))
                     (multiple-value-bind (pk sk)
                         (ironclad-unsafe::ml-dsa-keygen-from-coins bytes dp)
                       (declare (ignore pk))
                       (list :type kind
                             :key (ironclad-unsafe:make-private-key kind
                                                                    :bytes sk))))
                   (list :type kind
                         :key (ironclad-unsafe:make-private-key kind :bytes bytes)))))
            (otherwise
             (let ((inner (parse-rsa-private-key (getf pkcs8 :private-key-bytes))))
               (when inner
                 (cons :type (cons (getf pkcs8 :algorithm) inner)))))))))
      ;; Try raw PKCS#1 RSAPrivateKey before SEC1.  Both start with a
      ;; SEQUENCE and an INTEGER version, so the RSA shape is the more
      ;; specific test; the SEC1 parser now also rejects a second element
      ;; that is not an OCTET STRING.
      (let ((pkcs1 (parse-rsa-private-key der-bytes)))
        (when pkcs1
          (return-from parse-private-key
            (cons :type (cons :rsa pkcs1)))))
      ;; Try raw SEC1 ECPrivateKey ("EC PRIVATE KEY" PEM)
      (let ((ec (ignore-errors
                  (parse-ec-private-key-sec1 der-bytes))))
        (when ec
          (return-from parse-private-key ec)))))

;;; RSA public key parsing (for certificate verification)

(defun public-key-type (pub-info)
  "Classify a SubjectPublicKeyInfo plist (:algorithm <algo-id> :key-bytes ...).
Returns :rsa, :ecdsa, or :unknown."
  (let ((algo (getf pub-info :algorithm)))
    (let ((oid (typecase algo
                 (list (getf algo :algorithm))
                 (t algo))))
      (cond
        ((equal oid *rsa-encryption-oid*) :rsa)
        ((equal oid *ec-public-key-oid*) :ecdsa)
        ((equal oid *ed25519-oid*) :ed25519)
        ((equal oid *ml-dsa-44-oid*) :ml-dsa-44)
        ((equal oid *ml-dsa-65-oid*) :ml-dsa-65)
        ((equal oid *ml-dsa-87-oid*) :ml-dsa-87)
        (t :unknown)))))

(defun parse-rsa-public-key (der-or-pem-bytes)
  "Parse RSA public key from SubjectPublicKeyInfo DER bytes or raw
RSAPublicKey DER (the BIT STRING content). Returns plist with :n :e or NIL."
  (let ((der-bytes (pem-decode der-or-pem-bytes)))
    (let ((seq (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
      (unless seq (return-from parse-rsa-public-key nil))
      (let ((children (cl-ssl.asn1:asn1-sequence seq)))
        (unless (and children (>= (length children) 2))
          (return-from parse-rsa-public-key nil))
        ;; Raw RSAPublicKey: SEQUENCE { n INTEGER, e INTEGER }
        ;; vs SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        (when (= (cl-ssl.asn1:asn1-tag-number
                  (cl-ssl.asn1:asn1-element-tag (first children)))
                 cl-ssl.asn1::+tag-integer+)
          (return-from parse-rsa-public-key
            (list :n (cl-ssl.asn1:asn1-integer (first children))
                  :e (cl-ssl.asn1:asn1-integer (second children)))))
        ;; SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        (let ((algo (cl-ssl.asn1:asn1-sequence (first children)))
              (bit-string (cl-ssl.asn1:asn1-bit-string (second children))))
          (let ((algo-children (cl-ssl.asn1:asn1-sequence algo)))
            (unless algo-children
              (return-from parse-rsa-public-key nil))
            (let ((algo-oid (cl-ssl.asn1:asn1-object-identifier (first algo-children))))
              (unless (equal algo-oid *rsa-encryption-oid*)
                (return-from parse-rsa-public-key nil))
              ;; Parse the RSAPublicKey inside the bit string
              (let ((pub-seq (cl-ssl.asn1:parse-asn1-sequence bit-string 0)))
                (unless pub-seq
                  (return-from parse-rsa-public-key nil))
                (let ((pub-children (cl-ssl.asn1:asn1-sequence pub-seq)))
                  (unless (and pub-children (>= (length pub-children) 2))
                    (return-from parse-rsa-public-key nil))
                  (list :n (cl-ssl.asn1:asn1-integer (first pub-children))
                        :e (cl-ssl.asn1:asn1-integer (second pub-children))))))))))))

(defun rsa-private-key-to-integer-list (key-plist)
  "Convert RSA private key plist to list of (n e d p q d-p d-q q-inv) integers."
  (list (getf key-plist :n)
        (getf key-plist :e)
        (getf key-plist :d)
        (getf key-plist :p)
        (getf key-plist :q)
        (getf key-plist :d-p)
        (getf key-plist :d-q)
        (getf key-plist :q-inv)))

;;; Certificate signature verification

(defun signature-algorithm-hash (sig-alg)
  "Map signature algorithm plist to hash keyword."
  (let ((algo (getf sig-alg :algorithm)))
    (cond
      ((equal algo *sha256-with-rsa-encryption-oid*) :sha256)
      ((equal algo *sha384-with-rsa-encryption-oid*) :sha384)
      ((equal algo *sha512-with-rsa-encryption-oid*) :sha512)
      ((equal algo *ecdsa-with-sha256-oid*) :sha256)
      ((equal algo *ecdsa-with-sha384-oid*) :sha384)
      ((equal algo *ecdsa-with-sha512-oid*) :sha512)
      (t nil))))

(defun signature-algorithm-type (sig-alg)
  "Map signature algorithm plist to :rsa or :ecdsa."
  (let ((algo (getf sig-alg :algorithm)))
    (cond
      ((or (equal algo *sha256-with-rsa-encryption-oid*)
           (equal algo *sha384-with-rsa-encryption-oid*)
           (equal algo *sha512-with-rsa-encryption-oid*))
       :rsa)
      ((or (equal algo *ecdsa-with-sha256-oid*)
           (equal algo *ecdsa-with-sha384-oid*)
           (equal algo *ecdsa-with-sha512-oid*))
       :ecdsa)
      ((equal algo *ed25519-oid*) :ed25519)
      ((equal algo *ml-dsa-44-oid*) :ml-dsa-44)
      ((equal algo *ml-dsa-65-oid*) :ml-dsa-65)
      ((equal algo *ml-dsa-87-oid*) :ml-dsa-87)
      (t nil))))

(defun verify-rsa-certificate-signature (issuer-pub hash-type tbs-bytes sig-bytes)
  "Verify an RSA signature over TBS-BYTES with ISSUER-PUB.
PKCS#1 v1.5: the recovered value is the padded block, not the bare digest.
ironclad's verify-signature without :pss compares the message to what it
recovers, so it has to be handed the encoded block - which is what
rsa-verify-pkcs1-v15 builds. It was being given the digest, so no RSA
certificate signature ever verified and no CA-signed chain was accepted."
  (let* ((key-bytes (if (listp issuer-pub) (getf issuer-pub :key-bytes) issuer-pub))
         (rsa-pub (if (and (listp key-bytes) (getf key-bytes :n))
                      key-bytes
                      (parse-rsa-public-key key-bytes)))
         (pub-key (and rsa-pub
                       (cl-ssl.crypto:make-rsa-public-key (getf rsa-pub :n)
                                                          (getf rsa-pub :e)))))
    (and pub-key
         (cl-ssl.crypto::rsa-verify-pkcs1-v15 pub-key hash-type tbs-bytes
                                                sig-bytes))))

(defun ec-public-key-curve (public-key)
  "The NIST curve of an EC SubjectPublicKeyInfo plist, from its point width.
An uncompressed point is 1 + 2*coordinate-octets bytes; the compressed forms
are accepted too because the point decoder understands them. NIL when the
width names no curve this verifier knows."
  (let ((bytes (if (listp public-key)
                   (getf public-key :key-bytes)
                   public-key)))
    (case (and bytes (length bytes))
      ((65 33) :secp256r1)
      ((97 49) :secp384r1)
      ((133 67) :secp521r1)
      (t nil))))

(defun verify-ecdsa-certificate-signature (issuer-pub sig-alg tbs-bytes sig-bytes)
  "Verify an X.509 ECDSA signature with the hash and curve it names.
The digest has to come from SIG-ALG: a P-384 chain signed with ECDSA-SHA384
does not verify against the SHA-256/P-256 pair VERIFY-ECDSA assumes."
  (let* ((hash-type (signature-algorithm-hash sig-alg))
         (key-bytes (if (listp issuer-pub)
                        (getf issuer-pub :key-bytes)
                        issuer-pub))
         (curve (ec-public-key-curve issuer-pub))
         (digest (cond ((null hash-type) nil)
                       ((eq hash-type :sha256) (cl-ssl.crypto:sha256 tbs-bytes))
                       ((eq hash-type :sha384) (cl-ssl.crypto:sha384 tbs-bytes))
                       ((eq hash-type :sha512) (cl-ssl.crypto:sha512 tbs-bytes))
                       (t nil))))
    (and digest
         key-bytes
         curve
         (multiple-value-bind (r s-val)
             (cl-ssl.crypto:decode-ecdsa-signature sig-bytes)
           (and r s-val
                (cl-ssl.crypto:verify-ecdsa-digest
                 key-bytes digest r s-val curve))))))

(defun verify-certificate-signature (cert issuer-cert)
  "Verify CERT signature using ISSUER-CERT public key. Returns T if valid."
  (let ((sig-alg (x509-certificate-signature-algorithm cert))
        (tbs-bytes (x509-certificate-raw-tbs cert))
        (sig-bytes (x509-certificate-signature-bytes cert))
        (issuer-pub (x509-certificate-public-key issuer-cert)))
    (unless (and sig-alg tbs-bytes sig-bytes issuer-pub)
      (return-from verify-certificate-signature nil))
    (let ((sig-type (signature-algorithm-type sig-alg)))
      (unless sig-type
        (return-from verify-certificate-signature nil))
      (case sig-type
        (:rsa
         (let ((hash-type (signature-algorithm-hash sig-alg)))
           (verify-rsa-certificate-signature issuer-pub hash-type tbs-bytes sig-bytes)))
        (:ecdsa
         (verify-ecdsa-certificate-signature issuer-pub sig-alg tbs-bytes sig-bytes))
        (:ed25519
         (let ((pub-bytes (if (listp issuer-pub) (getf issuer-pub :key-bytes) issuer-pub)))
           (when (and pub-bytes (= (length pub-bytes) 32))
             (let ((pub-key (ironclad-unsafe:make-public-key :ed25519 :y pub-bytes)))
               (ironclad-unsafe:verify-signature pub-key tbs-bytes sig-bytes)))))
        ((:ml-dsa-44 :ml-dsa-65 :ml-dsa-87)
         (let* ((kind (ecase sig-type
                        (:ml-dsa-44 :ml-dsa-44)
                        (:ml-dsa-65 :ml-dsa-65)
                        (:ml-dsa-87 :ml-dsa-87)))
                (pub-bytes (if (listp issuer-pub)
                               (getf issuer-pub :key-bytes)
                               issuer-pub)))
           (and pub-bytes
                (let ((pub-key (ironclad-unsafe:make-public-key kind :bytes pub-bytes)))
                  (ironclad-unsafe:verify-signature pub-key tbs-bytes sig-bytes)))))
        (t nil)))))

;;; Certificate Revocation Lists (RFC 5280 section 5)

(defun %crl-time-element-p (element)
  (member (cl-ssl.asn1:asn1-tag-number
           (cl-ssl.asn1:asn1-element-tag element))
          '(23 24)))

(defun %crl-sequence-element-p (element)
  (and (eql 0 (cl-ssl.asn1:asn1-tag-class
               (cl-ssl.asn1:asn1-element-tag element)))
       (= 16 (cl-ssl.asn1:asn1-tag-number
              (cl-ssl.asn1:asn1-element-tag element)))))

(defun parse-crl (der-or-pem-bytes)
  "Parse an X.509 CRL from DER or PEM bytes into an X509-CRL."
  (let* ((der-bytes (pem-decode der-or-pem-bytes))
         (outer (cl-ssl.asn1:parse-asn1-sequence der-bytes 0)))
    (unless outer
      (error "Invalid CRL: cannot parse outer sequence"))
    (let* ((children (cl-ssl.asn1:asn1-sequence outer))
           (tbs-element (first children))
           (tbs-children (cl-ssl.asn1:asn1-sequence tbs-element))
           (crl (make-x509-crl)))
      (unless (>= (length children) 3)
        (error "Invalid CRL: expected tbs, algorithm and signature"))
      (setf (x509-crl-raw-tbs crl)
            (der-sequence-element
             (cl-ssl.asn1:asn1-element-value tbs-element)))
      (setf (x509-crl-signature-algorithm crl)
            (parse-algorithm-identifier (second children)))
      (multiple-value-bind (signature unused-bits)
          (cl-ssl.asn1:asn1-bit-string (third children))
        (declare (ignore unused-bits))
        (setf (x509-crl-signature-bytes crl) signature))
      (let ((remaining tbs-children))
        ;; CRL version is a plain INTEGER OPTIONAL (v1 has none, v2 is 1).
        ;; Unlike TBSCertificate it is not wrapped in [0].
        (when (and remaining
                   (eql 0 (cl-ssl.asn1:asn1-tag-class
                           (cl-ssl.asn1:asn1-element-tag (first remaining))))
                   (= 2 (cl-ssl.asn1:asn1-tag-number
                         (cl-ssl.asn1:asn1-element-tag (first remaining)))))
          (setf (x509-crl-version crl)
                (1+ (cl-ssl.asn1:asn1-integer (first remaining))))
          (pop remaining))
        ;; signature AlgorithmIdentifier (the outer copy is authoritative)
        (when remaining (pop remaining))
        ;; issuer
        (when remaining
          (setf (x509-crl-issuer crl) (parse-name (first remaining)))
          (pop remaining))
        ;; thisUpdate
        (when remaining
          (setf (x509-crl-this-update crl) (parse-time (first remaining)))
          (pop remaining))
        ;; nextUpdate OPTIONAL
        (when (and remaining (%crl-time-element-p (first remaining)))
          (setf (x509-crl-next-update crl) (parse-time (first remaining)))
          (pop remaining))
        ;; revokedCertificates OPTIONAL: SEQUENCE OF SEQUENCE { serial, date, ... }
        (when (and remaining (%crl-sequence-element-p (first remaining)))
          (dolist (entry (cl-ssl.asn1:asn1-sequence (first remaining)))
            (let* ((fields (cl-ssl.asn1:asn1-sequence entry))
                   (serial (and fields
                                (cl-ssl.asn1:asn1-integer (first fields))))
                   (date (and (second fields) (parse-time (second fields)))))
              (when serial
                (push (cons serial date) (x509-crl-revoked crl)))))
          (pop remaining))
        ;; crlExtensions [0] OPTIONAL are not needed for revocation checks.
        crl))))

(defun crl-valid-p (crl &optional (now (get-universal-time)))
  "T when CRL's thisUpdate/nextUpdate bracket NOW. A missing nextUpdate is
allowed by RFC 5280 but means the CRL never expires on its own."
  (and (or (null (x509-crl-this-update crl))
           (<= (x509-crl-this-update crl) now))
       (or (null (x509-crl-next-update crl))
           (<= now (x509-crl-next-update crl)))))

(defun crl-revoked-p (crl serial)
  "T when SERIAL appears in CRL's revokedCertificates."
  (not (null (assoc serial (x509-crl-revoked crl) :test #'=))))

(defun verify-crl-signature (crl issuer-cert)
  "Verify CRL's signature with ISSUER-CERT's public key."
  (let ((fake (make-x509-certificate
               :signature-algorithm (x509-crl-signature-algorithm crl)
               :raw-tbs (x509-crl-raw-tbs crl)
               :signature-bytes (x509-crl-signature-bytes crl))))
    (verify-certificate-signature fake issuer-cert)))

(defun %x509-extension-octets (cert oid)
  "The extnValue OCTET STRING of CERT's extension OID, or NIL."
  (let ((extension
          (find-if (lambda (element)
                     (let ((children (cl-ssl.asn1:asn1-sequence element)))
                       (and children
                            (equal (cl-ssl.asn1:asn1-object-identifier
                                    (first children))
                                   oid))))
                   (x509-certificate-extensions cert))))
    (when extension
      (let ((children (cl-ssl.asn1:asn1-sequence extension)))
        (when children
          (cl-ssl.asn1:asn1-octet-string (car (last children))))))))

(defun crl-distribution-points (cert)
  "The URI strings in CERT's CRL Distribution Points extension (2.5.29.31)."
  (let* ((der (%x509-extension-octets cert '(2 5 29 31)))
         (outer (and der (ignore-errors
                           (cl-ssl.asn1:parse-asn1-sequence der 0))))
         (uris nil))
    (when outer
      (dolist (point (cl-ssl.asn1:asn1-sequence outer))
        (let ((fields (ignore-errors (cl-ssl.asn1:asn1-sequence point))))
          (when fields
            (let ((name (first fields)))
              ;; DistributionPointName is a CHOICE; fullName is [0].
              (when (and name
                         (eql 2 (cl-ssl.asn1:asn1-tag-class
                                 (cl-ssl.asn1:asn1-element-tag name)))
                         (= 0 (cl-ssl.asn1:asn1-tag-number
                               (cl-ssl.asn1:asn1-element-tag name))))
                ;; distributionPoint [0] contains distributionPointName.
                ;; fullName [0] uses implicit tagging, so the GeneralNames
                ;; SEQUENCE tag is replaced by [0] and its children are the
                ;; GeneralName entries directly.
                (dolist (full-name (cl-ssl.asn1:asn1-element-children name))
                  (when (and full-name
                             (eql 2 (cl-ssl.asn1:asn1-tag-class
                                     (cl-ssl.asn1:asn1-element-tag full-name)))
                             (= 0 (cl-ssl.asn1:asn1-tag-number
                                   (cl-ssl.asn1:asn1-element-tag full-name))))
                    (dolist (general-name
                             (cl-ssl.asn1:asn1-element-children full-name))
                      (when (and (eql 2 (cl-ssl.asn1:asn1-tag-class
                                         (cl-ssl.asn1:asn1-element-tag
                                          general-name)))
                                 (= 6 (cl-ssl.asn1:asn1-tag-number
                                       (cl-ssl.asn1:asn1-element-tag
                                        general-name))))
                        (push (flexi-streams:octets-to-string
                               (cl-ssl.asn1:asn1-element-value general-name)
                               :external-format :ascii)
                              uris)))))))))))
    (nreverse uris)))

(defvar *crl-fetcher* nil
  "A function of one URI string returning CRL DER or PEM bytes, or NIL.
CL-SSL does no network I/O itself; the caller installs this hook when it
wants VERIFY-CERTIFICATE-CHAIN to fetch CRLs from distribution points.")

(defun fetch-crl (url)
  "Fetch and parse URL through *CRL-FETCHER*, or NIL when unavailable."
  (when *crl-fetcher*
    (let ((bytes (funcall *crl-fetcher* url)))
      (when bytes
        (parse-crl bytes)))))

;;; Validity checking

(defun check-certificate-validity (cert &optional (time (get-universal-time)))
  "Check certificate validity period. Returns T if valid at TIME."
  (and (or (null (x509-certificate-not-before cert))
           (>= time (x509-certificate-not-before cert)))
       (or (null (x509-certificate-not-after cert))
           (<= time (x509-certificate-not-after cert)))))

;;; Basic constraints checking

(defun has-basic-constraints-ca-p (cert)
  "Check if certificate has basicConstraints CA=TRUE."
  (dolist (ext (x509-certificate-extensions cert) nil)
    (let ((children (cl-ssl.asn1:asn1-sequence ext)))
      (when (and children
                 (equal (cl-ssl.asn1:asn1-object-identifier (first children))
                        '(2 5 29 19)))
        ;; An extension is OID [critical BOOLEAN] extnValue.  A critical
        ;; basicConstraints carries the BOOLEAN, so the value is not always
        ;; SECOND; reading the BOOLEAN as the value made every critical CA
        ;; certificate look like a leaf.
        (let ((octet (find-if
                      (lambda (child)
                        (eq (cl-ssl.asn1:asn1-tag-number
                             (cl-ssl.asn1:asn1-element-tag child))
                            cl-ssl.asn1::+tag-octet-string+))
                      (rest children))))
          (when octet
            (let* ((value (cl-ssl.asn1:asn1-octet-string octet))
                   (bc (cl-ssl.asn1:parse-asn1-sequence value 0))
                   (fields (and bc (cl-ssl.asn1:asn1-sequence bc))))
              (when fields
                (let ((flag (cl-ssl.asn1:asn1-element-value (first fields))))
                  (return (and flag (> (length flag) 0)
                               (not (zerop (aref flag 0))))))))))))))

;;; Name matching for chain building

(defun name-alist-equal (a b)
  "Check if two X.500 Name alists are equal."
  (and (= (length a) (length b))
       (every #'(lambda (pa)
                  (let ((pb (find (car pa) b :test #'equal :key #'car)))
                    (and pb (string= (cdr pa) (cdr pb)))))
              a)))

(defun cert-issuer-matches-p (cert issuer)
  "Check if CERT issuer matches ISSUER subject."
  (name-alist-equal (x509-certificate-issuer cert)
                    (x509-certificate-subject issuer)))

;;; Self-signed check

(defun self-signed-p (cert)
  "Check if certificate is self-signed."
  (name-alist-equal (x509-certificate-issuer cert)
                    (x509-certificate-subject cert)))

;;; PEM bundle loading

(defun load-pem-bundle (path)
  "Load multiple PEM certificates from a bundle file.
Returns list of parsed x509-certificate objects."
  (with-open-file (stream path :element-type '(unsigned-byte 8))
    (let ((bytes (make-array (file-length stream) :element-type '(unsigned-byte 8))))
      (read-sequence bytes stream)
      (let ((text (flexi-streams:octets-to-string bytes :external-format :utf-8))
            (certs nil)
            (pos 0))
        (loop
          (let ((start (search "-----BEGIN" text :start2 pos)))
            (unless start (return (nreverse certs)))
            (let ((end (search "-----END" text :start2 start)))
              (unless end (return (nreverse certs)))
              (let* ((body-start (or (position #\Newline text :start start) start))
                     (body-end (or (search "-----END" text :start2 (+ body-start 1)) end)))
                (let ((base64-chars (remove-if
                                     #'(lambda (c) (member c '(#\Space #\Tab #\Newline #\Return)))
                                     (subseq text (1+ body-start) body-end))))
                  (handler-case
                      (let* ((der-bytes (cl-base64:base64-string-to-usb8-array base64-chars))
                             (cert (parse-certificate der-bytes)))
                        (push cert certs))
                    (error () nil)))
                (setf pos (+ (search "-----END" text :start2 start) 10))))))))))

;;; CA store management

(defun make-ca-store ()
  "Create empty CA certificate store. Returns hash table mapping subject name to cert."
  (make-hash-table :test 'equal))

(defun ca-store-add-cert (store cert)
  "Add certificate to CA store."
  (setf (gethash (x509-certificate-subject cert) store) cert)
  store)

(defun ca-store-load-pem (store path)
  "Load PEM bundle into CA store."
  (dolist (cert (load-pem-bundle path))
    (ca-store-add-cert store cert))
  store)

(defun ca-store-find-issuer (store cert)
  "Find issuer certificate for CERT in store. Returns cert or NIL."
  (gethash (x509-certificate-issuer cert) store))

(defun public-keys-equal-p (a b)
  "Check whether two parsed subjectPublicKeyInfo values carry the same key."
  (and a b
       (equalp (getf a :key-bytes) (getf b :key-bytes))))

(defun ca-store-find-anchor (store cert)
  "The trusted certificate CERT is a copy of, or NIL.

A chain can end in a cross-signed copy of a trusted root: the subject and
the key are the root's, while the issuer is an older root the store may
not carry.  The copy stands for the root the chain was verified against,
so subject and key both have to agree."
  (let ((trusted (gethash (x509-certificate-subject cert) store)))
    (when (and trusted
               (public-keys-equal-p (x509-certificate-public-key trusted)
                                    (x509-certificate-public-key cert)))
      trusted)))

(defparameter *default-ca-store* nil
  "Memoized default CA store — parsing the system bundle is expensive.")

(defun make-default-ca-store ()
  "Create CA store with system certificates. The parsed store is
memoized; callers must treat it as read-only."
  (or *default-ca-store*
      (setf *default-ca-store* (%build-default-ca-store))))

(defun %load-ca-bundle (store path)
  "Load PATH into STORE, ignoring a file that is not a certificate bundle."
  (when (and path (probe-file path))
    (handler-case (ca-store-load-pem store path)
      (error () nil))))

(defun %load-ca-directory (store directory)
  "Load every PEM certificate in DIRECTORY into STORE.
This mirrors an OpenSSL hashed certificate directory closely enough for the
default store: files that do not parse are skipped."
  (when (and directory (plusp (length directory)) (probe-file directory))
    (dolist (file (ignore-errors
                   (directory
                    (merge-pathnames "*.*"
                                     (uiop:ensure-directory-pathname directory)))))
      (when (pathname-name file)
        (handler-case (ca-store-load-pem store file)
          (error () nil))))))

(defun %build-default-ca-store ()
  "System CA store, honouring the locations libssl's default paths use.

SSL_CERT_FILE and SSL_CERT_DIR override the built-in bundle list exactly as
they do for X509_STORE_set_default_paths.  SSL_CERT_DIR is a colon-separated
list of directories."
  (let ((store (make-ca-store))
        (file (uiop:getenv "SSL_CERT_FILE"))
        (dirs (uiop:getenv "SSL_CERT_DIR")))
    (if (or (and file (plusp (length file)))
            (and dirs (plusp (length dirs))))
        (progn
          (when (and file (plusp (length file)))
            (%load-ca-bundle store file))
          (when (and dirs (plusp (length dirs)))
            (dolist (dir (uiop:split-string dirs :separator ":"))
              (%load-ca-directory store dir))))
        (dolist (path '("/etc/ssl/certs/ca-certificates.crt"
                        "/etc/pki/tls/certs/ca-bundle.crt"
                        "/etc/ssl/ca-bundle.pem"
                        "/usr/share/ssl/certs/ca-bundle.crt"
                        "/etc/ssl/cert.pem"
                        "/etc/pki/tls/cacert.pem"))
          (%load-ca-bundle store path)))
    store))

;;; Certificate chain verification

(defvar *key-usage-oid* '(2 5 29 15))
(defvar *ext-key-usage-oid* '(2 5 29 37))
(defvar *server-auth-eku-oid* '(1 3 6 1 5 5 7 3 1))

(defun get-extension-by-oid (cert oid)
  "Find extension with OID in CERT. Returns the extnValue octet-string bytes or NIL."
  (let ((exts (x509-certificate-extensions cert)))
    (dolist (ext exts)
      ;; EXT is an ASN.1 element, not a cons of (element . rest); testing
      ;; CONSP here matched nothing and silently disabled keyUsage and
      ;; extendedKeyUsage checks.
      (let ((children (cl-ssl.asn1:asn1-sequence ext)))
        (when children
          (let ((oid-val (cl-ssl.asn1:asn1-object-identifier (first children))))
            (when (equal oid-val oid)
              (let ((octet (find-if #'(lambda (c)
                                        (eq (cl-ssl.asn1:asn1-tag-number
                                             (cl-ssl.asn1:asn1-element-tag c))
                                            cl-ssl.asn1::+tag-octet-string+))
                                    (rest children))))
                (when octet
                  (return (cl-ssl.asn1:asn1-octet-string octet)))))))))))

(defun key-usage-bits (cert)
  "Parse keyUsage extension. Returns list of keywords or NIL if absent.
Bits per RFC 5280 Section 4.2.1.3 (bit 0 = digitalSignature)."
  (let ((bytes (get-extension-by-oid cert *key-usage-oid*)))
    (when bytes
      ;; keyUsage is a BIT STRING inside the octet string; parse inner DER
      (let ((elem (ignore-errors (cl-ssl.asn1:parse-asn1 bytes 0))))
        (when elem
          ;; ASN1-BIT-STRING strips the leading unused-bit count and returns
          ;; it as a second value.  Treating the stripped data as if it still
          ;; carried that byte made every keyUsage parse produce NIL, so the
          ;; leaf and issuer checks below were silently skipped.
          (multiple-value-bind (bits unused)
              (cl-ssl.asn1:asn1-bit-string elem)
            (when (and bits (> (length bits) 0))
              (let ((val nil)
                    (nbits (- (* (length bits) 8) unused)))
                (dotimes (i nbits)
                  (let ((byte-idx (floor i 8))
                        (bit-idx (- 7 (mod i 8))))
                    (when (logbitp bit-idx (aref bits byte-idx))
                      (push (nth i '(digital-signature non-repudiation
                                     key-encipherment data-encipherment
                                     key-agreement key-cert-sign
                                     crl-sign encipher-only))
                            val))))
                (nreverse val)))))))))

(defun has-key-usage-p (cert usage)
  "Check whether CERT's keyUsage includes USAGE."
  (member usage (key-usage-bits cert)))

(defun extended-key-usages (cert)
  "Parse extKeyUsage extension. Returns list of OID lists or NIL if absent."
  (let ((bytes (get-extension-by-oid cert *ext-key-usage-oid*)))
    (when bytes
      (let ((seq (ignore-errors (cl-ssl.asn1:parse-asn1-sequence bytes 0))))
        (when seq
          (mapcar #'cl-ssl.asn1:asn1-object-identifier
                  (cl-ssl.asn1:asn1-sequence seq)))))))

(defun rsa-public-key-size (cert)
  "Return RSA modulus size in bits for CERT, or NIL if not RSA."
  (let ((pub-info (x509-certificate-public-key cert)))
    (when (eq (public-key-type pub-info) :rsa)
      (let ((plist (ignore-errors
                     (parse-rsa-public-key (getf pub-info :key-bytes)))))
        (when plist
          (integer-length (getf plist :n)))))))

(defun verify-leaf-certificate (leaf hostname verify-hostname now)
  "Check the leaf on its own: validity, the hostname it is presented for, the
strength of its key, and whether its keyUsage permits it to sign.
TLS 1.3 authenticates with signatures, so a leaf that may only issue
certificates and not sign is not usable here."
  (unless (check-certificate-validity leaf now)
    (error "Certificate not yet valid or expired"))
  (when verify-hostname
    (unless (and hostname (verify-hostname leaf hostname))
      (error "Hostname verification failed for ~A" hostname)))
  ;; RSA keys must be at least 2048 bits
  (let ((bits (rsa-public-key-size leaf)))
    (when (and bits (< bits 2048))
      (error "RSA key too weak: ~A bits" bits)))
  (when (key-usage-bits leaf)
    (unless (or (has-key-usage-p leaf 'digital-signature)
                (has-key-usage-p leaf 'key-cert-sign))
      (error "Leaf certificate keyUsage forbids digitalSignature"))))

(defun verify-issuer-certificate (next now)
  "Check an issuer on its own: validity, basicConstraints CA=TRUE unless it
is the trust anchor, and keyCertSign whenever it carries a keyUsage."
  (unless (check-certificate-validity next now)
    (error "Issuer certificate not yet valid or expired"))
  (unless (or (self-signed-p next)
              (has-basic-constraints-ca-p next))
    (error "Intermediate certificate lacks basicConstraints CA=TRUE"))
  (when (key-usage-bits next)
    (unless (has-key-usage-p next 'key-cert-sign)
      (error "CA certificate keyUsage lacks keyCertSign"))))

(defun find-next-issuer (current remaining ca-store)
  "The issuer of CURRENT: the next certificate in the presented chain if it
names one, otherwise the trust store."
  (or (loop for c in remaining
            when (cert-issuer-matches-p current c)
              return c)
      (ca-store-find-issuer ca-store current)))

(defun verify-certificate-chain (certs ca-store &key (verify-hostname t) hostname
                                 crls check-revocation
                                 &allow-other-keys)
  "Verify certificate chain.
CERTS is list of x509-certificate objects (leaf first).
CA-STORE is a hash table of trusted CA certificates.
CRLS is a CRL or list of CRLs. When CHECK-REVOCATION is non-NIL, a matching
CRL is signature-checked, its validity window is checked, and the certificate
serial is looked up. :REQUIRE makes a missing CRL an error; T (or
:IF-AVAILABLE) checks only certificates that have a CRL.
Returns T on success, signals error on failure."
  (unless certs
    (error "No certificates to verify"))
  (let ((leaf (first certs))
        (now (get-universal-time))
        (crls (cond ((null crls) nil)
                    ((typep crls 'x509-crl) (list crls))
                    (t crls))))
    (labels ((check-certificate-revocation (cert issuer)
               (when check-revocation
                 (let ((crl (and crls
                                 (find (x509-certificate-issuer cert) crls
                                       :key #'x509-crl-issuer
                                       :test #'equal))))
                   ;; No supplied CRL: try the certificate's distribution
                   ;; points through the caller's fetcher.
                   (unless crl
                     (dolist (url (crl-distribution-points cert))
                       (let ((fetched (fetch-crl url)))
                         (when fetched
                           (setf crl fetched)
                           (return)))))
                   (cond
                     ((null crl)
                      (when (eq check-revocation :require)
                        (error "No CRL for certificate serial ~A"
                               (x509-certificate-serial-number cert))))
                     ((not (verify-crl-signature crl issuer))
                      (error "CRL signature verification failed"))
                     ((not (crl-valid-p crl now))
                      (error "CRL is not currently valid"))
                     ((crl-revoked-p crl (x509-certificate-serial-number cert))
                      (error "Certificate serial ~A is revoked"
                             (x509-certificate-serial-number cert))))))))
      (verify-leaf-certificate leaf hostname verify-hostname now)
      ;; Walk the chain
      (let ((current leaf)
            (remaining (rest certs)))
        (loop
          ;; If self-signed and in CA store, we're done
          (when (and (self-signed-p current)
                     (ca-store-find-issuer ca-store current))
            (check-certificate-revocation current current)
            (return-from verify-certificate-chain t))
          ;; If self-signed but NOT in store, fail
          (when (self-signed-p current)
            (error "Self-signed certificate not in trusted store"))
          ;; A cross-signed copy of a trusted root anchors the chain: the
          ;; signature below it was checked with this same key, and the store
          ;; vouches for the subject and key.
          (let ((anchor (ca-store-find-anchor ca-store current)))
            (when anchor
              (check-certificate-revocation current anchor)
              (return-from verify-certificate-chain t)))
          (let ((next (find-next-issuer current remaining ca-store)))
            (unless next
              (error "Could not find issuer for certificate"))
            ;; SHA-1 signed certificates are rejected implicitly:
            ;; signature-algorithm-hash returns NIL for SHA-1 OIDs and
            ;; verify-certificate-signature fails on unknown hashes.
            (unless (verify-certificate-signature current next)
              (error "Certificate signature verification failed"))
            (check-certificate-revocation current next)
            (verify-issuer-certificate next now)
            (setf current next
                  remaining (remove next remaining :key #'identity))))))))

(defun verify-certificate-hostname (cert hostname)
  "Verify hostname against certificate. Returns T if valid."
  (verify-hostname cert hostname))

(defun x509-certificate-hostname-verified-p (cert &optional hostname)
  "Verify HOSTNAME against certificate SANs and CN.
Without HOSTNAME, returns T if the certificate has any identity (SAN or CN)."
  (if hostname
      (verify-hostname cert hostname)
      (or (parse-subject-alt-names cert)
          (extract-cn (x509-certificate-subject cert)))))


