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
