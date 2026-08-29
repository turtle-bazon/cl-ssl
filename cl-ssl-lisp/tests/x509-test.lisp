(in-package #:cl-ssl-lisp-tests)

(def-suite x509-suite
  :description "X.509 certificate parsing tests")

(in-suite x509-suite)

(test certificate-struct
  "Test X.509 certificate struct creation"
  (let ((cert (cl-ssl.x509::make-x509-certificate)))
    (is (not (null cert)))
    (is (null (cl-ssl.x509:x509-certificate-version cert)))))
