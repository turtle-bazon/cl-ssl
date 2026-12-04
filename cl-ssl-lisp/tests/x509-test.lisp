(in-package #:cl-ssl-lisp-tests)

(defparameter *x509-cert-dir*
  (merge-pathnames "tests/certs/"
                   (asdf:system-source-directory :cl-ssl-lisp))
  "Where this suite's fixtures live, so a checkout anywhere works.")

(defun ip-san-cert-file (name)
  (merge-pathnames name *x509-cert-dir*))


(defun parse-ip-san-cert ()
  (let ((bytes (with-open-file (stream (ip-san-cert-file "ip-san-cert.pem")
                                       :element-type
                                       '(unsigned-byte 8))
                 (let ((out (make-array (file-length stream)
                                        :element-type
                                        '(unsigned-byte 8))))
                   (read-sequence out stream)
                   out))))
    (cl-ssl.x509:parse-certificate
     (cl-ssl.x509:pem-decode bytes))))

(defun run-x509-san-tests (check)
  (funcall check "SubjectAltName parses dNSName and iPAddress values"
    (lambda ()
      (let ((sans (cl-ssl.x509:parse-subject-alt-names
                   (parse-ip-san-cert))))
        (and (member "example.test" sans :test #'string=)
             (member "127.0.0.1" sans :test #'string=)
             (member "::1" sans :test #'string=)))))
  (funcall check "IP SANs verify IP literals"
    (lambda ()
      (let ((cert (parse-ip-san-cert)))
        (and (cl-ssl.x509:verify-hostname cert "127.0.0.1")
             (cl-ssl.x509:verify-hostname cert "::1")
             (cl-ssl.x509:verify-hostname cert "example.test")
             (not (cl-ssl.x509:verify-hostname cert "127.0.0.2"))))))
  (funcall check "TBS extensions are parsed"
    (lambda ()
      (let ((cert (parse-ip-san-cert)))
        (and (cl-ssl.x509:x509-certificate-extensions cert)
             (string= (cl-ssl.x509:extract-cn
                       (cl-ssl.x509:x509-certificate-subject cert))
                      "example.test"))))))

;;; ECDSA chains whose signature algorithm and curve are not P-256/SHA-256.
;;; Let's Encrypt signs with ECDSA P-384 and SHA-384, so this is the shape a
;;; real ACME server presents.

(defun load-test-cert (name)
  (first (cl-ssl.x509:load-pem-bundle (ip-san-cert-file name))))

(defun read-test-octets (path)
  (with-open-file (stream path :element-type '(unsigned-byte 8))
    (let ((out (make-array (file-length stream)
                           :element-type '(unsigned-byte 8))))
      (read-sequence out stream)
      out)))

(defun p384-chain-and-store ()
  "VALUES leaf intermediate and a CA store holding the P-384 root."
  (let ((leaf (load-test-cert "ecdsa-p384-leaf.pem"))
        (intermediate (load-test-cert "ecdsa-p384-intermediate.pem"))
        (root (load-test-cert "ecdsa-p384-root.pem"))
        (store (cl-ssl.x509:make-ca-store)))
    (cl-ssl.x509:ca-store-add-cert store root)
    (values leaf intermediate store)))

(defun run-x509-chain-tests (check)
  (funcall check "ECDSA P-384/SHA-384 chain verifies"
    (lambda ()
      (multiple-value-bind (leaf intermediate store) (p384-chain-and-store)
        (handler-case
            (and (cl-ssl.x509:verify-certificate-chain
                  (list leaf intermediate) store
                  :hostname "ecdsa-p384.example.test")
                 t)
          (error () nil)))))
  (funcall check "ECDSA-SHA384 certificate signature verifies"
    (lambda ()
      (multiple-value-bind (leaf intermediate) (p384-chain-and-store)
        (cl-ssl.x509:verify-certificate-signature leaf intermediate))))
  (funcall check "ECDSA chain rejects a wrong hostname"
    (lambda ()
      (multiple-value-bind (leaf intermediate store) (p384-chain-and-store)
        (handler-case
            (progn
              (cl-ssl.x509:verify-certificate-chain
               (list leaf intermediate) store
               :hostname "wrong.example.test")
              nil)
          (error () t)))))
  (funcall check "PKCS#1 and PKCS#8 RSA keys parse as RSA, not EC"
    (lambda ()
      (let ((pkcs1 (cl-ssl.x509:parse-private-key
                    (read-test-octets
                     (ip-san-cert-file "server-key-pkcs1.pem"))))
            (pkcs8 (cl-ssl.x509:parse-private-key
                    (read-test-octets
                     (ip-san-cert-file "server-key.pem")))))
        ;; A PKCS#1 RSAPrivateKey starts like a SEC1 ECPrivateKey (SEQUENCE,
        ;; INTEGER version), so the EC parser used to claim it and the server
        ;; signed CertificateVerify with ECDSA against an RSA certificate.
        (and (eq :rsa (getf pkcs1 :type))
             (integerp (getf pkcs1 :n))
             (null (getf pkcs1 :private-key-x))
             (eq :rsa (getf pkcs8 :type))
             (integerp (getf pkcs8 :n))))))
  (funcall check "PEM bundles decode leaf first and encode every certificate"
    (lambda ()
      (let* ((leaf-file (ip-san-cert-file "ecdsa-p384-leaf.pem"))
             (intermediate-file (ip-san-cert-file
                                 "ecdsa-p384-intermediate.pem"))
             (bundle (concatenate '(vector (unsigned-byte 8))
                                  (read-test-octets leaf-file)
                                  (read-test-octets intermediate-file)))
             (chain (cl-ssl.x509:pem-decode-all bundle))
             (message (cl-ssl.handshake::encode-certificate chain))
             ;; ENCODE-CERTIFICATE returns handshake type(1) + length(3)
             ;; before the certificate_list.
             (payload (subseq message 4)))
        (and (= 2 (length chain))
             (equalp (cl-ssl.x509:pem-decode
                      (read-test-octets leaf-file))
                     (first chain))
             ;; certificate_list_length is the sum of every entry's
             ;; 3-byte length prefix and DER body.
             (= (+ (* 2 3) (reduce #'+ chain :key #'length))
                (+ (ash (aref payload 0) 16)
                   (ash (aref payload 1) 8)
                   (aref payload 2)))
             ;; The first entry's length is the leaf's DER length.
             (= (length (first chain))
                (+ (ash (aref payload 3) 16)
                   (ash (aref payload 4) 8)
                   (aref payload 5)))))))
  (funcall check "Critical basicConstraints and keyUsage parse"
    (lambda ()
      (multiple-value-bind (leaf intermediate) (p384-chain-and-store)
        (and (not (cl-ssl.x509:has-basic-constraints-ca-p leaf))
             (cl-ssl.x509:has-basic-constraints-ca-p intermediate)
             (member 'cl-ssl.x509::digital-signature
                     (cl-ssl.x509:key-usage-bits leaf))
             (member 'cl-ssl.x509::key-cert-sign
                     (cl-ssl.x509:key-usage-bits intermediate))
             (member '(1 3 6 1 5 5 7 3 1)
                     (cl-ssl.x509:extended-key-usages leaf)
                     :test #'equal)))))
  ;; A chain can end in a cross-signed copy of a trusted root.  Cloudflare's
  ;; SSL.com chain for example.com does: its last certificate carries the
  ;; SSL.com root's subject and key but is signed by AAA Certificate Services.
  ;; The trust store has the self-signed SSL.com root, not that signer, so
  ;; the walk used to stop at "Could not find issuer for certificate".
  (funcall check "A cross-signed copy of a trusted root anchors the chain"
    (lambda ()
      (let ((store (cl-ssl.x509:make-ca-store)))
        (cl-ssl.x509:ca-store-add-cert store (load-test-cert "cross-root-a.pem"))
        (handler-case
            (and (cl-ssl.x509:verify-certificate-chain
                  (list (load-test-cert "cross-leaf.pem")
                        (load-test-cert "cross-signed-root-a.pem"))
                  store
                  :hostname "cross.example.test")
                 t)
          (error () nil)))))
  (funcall check "A same-name root with another key does not anchor the chain"
    (lambda ()
      (let ((store (cl-ssl.x509:make-ca-store)))
        ;; The decoy has the subject of the real root but a different key, so
        ;; the signatures below the anchor were not made by it.
        (cl-ssl.x509:ca-store-add-cert
         store (load-test-cert "cross-root-a-decoy.pem"))
        (handler-case
            (progn
              (cl-ssl.x509:verify-certificate-chain
               (list (load-test-cert "cross-leaf.pem")
                     (load-test-cert "cross-signed-root-a.pem"))
               store
               :hostname "cross.example.test")
              nil)
          (error () t))))))

(defun run-crl-tests (check)
  (let* ((ca (load-test-cert "ca-cert.pem"))
         (good (load-test-cert "good-cert.pem"))
         (revoked (load-test-cert "revoked-cert.pem"))
         (crl-bytes (read-test-octets (ip-san-cert-file "crl.pem")))
         (crl (cl-ssl.x509:parse-crl crl-bytes))
         (store (cl-ssl.x509:make-ca-store)))
    (cl-ssl.x509:ca-store-add-cert store ca)
    (funcall check "CRL parses its issuer and revoked serial"
      (lambda ()
        (and (equal (cl-ssl.x509:x509-crl-issuer crl)
                    (cl-ssl.x509:x509-certificate-subject ca))
             (cl-ssl.x509:crl-revoked-p
              crl (cl-ssl.x509:x509-certificate-serial-number revoked))
             (not (cl-ssl.x509:crl-revoked-p
                   crl (cl-ssl.x509:x509-certificate-serial-number good))))))
    (funcall check "CRL signature verifies with its issuer"
      (lambda () (cl-ssl.x509:verify-crl-signature crl ca)))
    (funcall check "A good certificate passes CRL checking"
      (lambda ()
        (handler-case
            (progn
              (cl-ssl.x509:verify-certificate-chain
               (list good ca) store :verify-hostname nil
               :crls (list crl) :check-revocation t)
              t)
          (error () nil))))
    (funcall check "A revoked certificate fails CRL checking"
      (lambda ()
        (handler-case
            (progn
              (cl-ssl.x509:verify-certificate-chain
               (list revoked ca) store :verify-hostname nil
               :crls (list crl) :check-revocation t)
              nil)
          (error () t))))
    (funcall check "A missing CRL fails only when required"
      (lambda ()
        (and (handler-case
                 (progn
                   (cl-ssl.x509:verify-certificate-chain
                    (list good ca) store :verify-hostname nil
                    :crls nil :check-revocation t)
                   t)
               (error () nil))
             (handler-case
                 (progn
                   (cl-ssl.x509:verify-certificate-chain
                    (list good ca) store :verify-hostname nil
                    :crls nil :check-revocation :require)
                   nil)
               (error () t)))))
    (funcall check "CRL distribution points parse"
      (lambda ()
        (equal (cl-ssl.x509:crl-distribution-points revoked)
               '("http://example.test/crl.pem"))))
    (funcall check "A revoked certificate is caught through the CRL fetcher"
      (lambda ()
        (let ((cl-ssl.x509:*crl-fetcher*
                (lambda (url)
                  (when (string= url "http://example.test/crl.pem")
                    crl-bytes))))
          (handler-case
              (progn
                (cl-ssl.x509:verify-certificate-chain
                 (list revoked ca) store :verify-hostname nil
                 :crls nil :check-revocation t)
                nil)
            (error () t)))))
    (funcall check "A good certificate passes through the CRL fetcher"
      (lambda ()
        (let ((cl-ssl.x509:*crl-fetcher*
                (lambda (url)
                  (when (string= url "http://example.test/crl.pem")
                    crl-bytes))))
          (handler-case
              (progn
                (cl-ssl.x509:verify-certificate-chain
                 (list good ca) store :verify-hostname nil
                 :crls nil :check-revocation t)
                t)
            (error () nil)))))))
