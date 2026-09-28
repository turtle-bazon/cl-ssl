(in-package #:cl-ssl-lisp-tests)

(defun make-test-runner ()
  (let ((passed 0) (failed 0))
    (values (lambda (name test)
              (handler-case
                  (if (funcall test)
                      (progn (format t "  PASS: ~A~%" name) (incf passed))
                      (progn (format t "  FAIL: ~A~%" name) (incf failed)))
                (error (e)
                  (format t "  FAIL: ~A (~A)~%" name e)
                  (incf failed))))
            (lambda () (values passed failed)))))

(defun run-asn1-tests (check)
  (funcall check "Parse tag"
    (lambda ()
      (let ((bytes #(#x02)))
        (multiple-value-bind (tag consumed)
            (cl-ssl.asn1::read-tag bytes 0)
          (and (= consumed 1)
               (= (cl-ssl.asn1::asn1-tag-number tag) 2))))))
  (funcall check "Parse length"
    (lambda ()
      (multiple-value-bind (length consumed)
          (cl-ssl.asn1::read-length #(#x05) 0)
        (and (= consumed 1) (= length 5)))))
  (funcall check "Parse integer"
    (lambda ()
      (multiple-value-bind (element consumed)
          (cl-ssl.asn1:parse-asn1 #(#x02 #x01 #x05) 0)
        (and (= consumed 3)
             (= (cl-ssl.asn1:asn1-integer element) 5))))))

(defun run-crypto-tests (check)
  (funcall check "SHA-256"
    (lambda ()
      (let ((data (flexi-streams:string-to-octets "hello" :external-format :utf-8))
            (expected #(#x2C #xF2 #x4D #xBA #x5F #xB0 #xA3 #x0E
                        #x26 #xE8 #x3B #x2A #xC5 #xB9 #xE2 #x9E
                        #x1B #x16 #x1E #x5C #x1F #xA7 #x42 #x5E
                        #x73 #x04 #x33 #x62 #x93 #x8B #x98 #x24)))
        (equalp (cl-ssl.crypto:sha256 data) expected))))
  (funcall check "HMAC-SHA256"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 32))
            (data (flexi-streams:string-to-octets "test" :external-format :utf-8)))
        (and (= (length key) 32)
             (let ((result (cl-ssl.crypto:hmac-sha256 key data)))
               (and (= (length result) 32)
                    (equalp result (cl-ssl.crypto:hmac-sha256 key data))))))))
  (funcall check "Random bytes"
    (lambda ()
      (let ((bytes (cl-ssl.crypto:generate-random-bytes 32)))
        (and (= (length bytes) 32)
             (not (equalp bytes (cl-ssl.crypto:generate-random-bytes 32))))))))

(defun run-record-tests (check)
  (funcall check "Encode record"
    (lambda ()
      (let ((record (cl-ssl.record::make-tls-record
                     :content-type cl-ssl.record::+content-handshake+
                     :version cl-ssl.record::+tls-version-1-2+
                     :length 0
                     :payload #())))
        (let ((encoded (cl-ssl.record::encode-record record)))
          (= (length encoded) 5))))))

(defun run-handshake-tests (check)
  (funcall check "Encode ClientHello"
    (lambda ()
      (let ((msg (cl-ssl.handshake::encode-client-hello
                  (cl-ssl.handshake::init-handshake-state))))
        (and (> (length msg) 4)
             (= (aref msg 0) cl-ssl.handshake::+handshake-client-hello+)))))
  (funcall check "Encode ServerHelloDone"
    (lambda ()
      (let ((msg (cl-ssl.handshake::encode-server-hello-done)))
        (and (= (aref msg 0) cl-ssl.handshake::+handshake-server-hello-done+)
             (= (logior (ash (aref msg 1) 16)
                        (ash (aref msg 2) 8)
                        (aref msg 3))
                0))))))

(defun run-tests ()
  "Run all cl-ssl tests."
  (format t "~%=== CL-SSL Tests ===~%~%")
  (multiple-value-bind (check get-results) (make-test-runner)
    (format t "--- ASN.1 Tests ---~%")
    (run-asn1-tests check)
    (format t "~%--- Crypto Tests ---~%")
    (run-crypto-tests check)
    (format t "~%--- Record Tests ---~%")
    (run-record-tests check)
    (format t "~%--- Handshake Tests ---~%")
    (run-handshake-tests check)
    (format t "~%--- TLS 1.0 Tests ---~%")
    (run-tls-1.0-tests check)
    (format t "~%--- TLS 1.1 Tests ---~%")
    (run-tls-1.1-tests check)
    (format t "~%--- TLS 1.2 Tests ---~%")
    (run-tls-1.2-tests check)
    (format t "~%--- TLS 1.3 Tests ---~%")
    (run-tls-1.3-tests check)
    (format t "~%--- Certificate Verification Tests ---~%")
    (run-cert-verify-tests check)
    (format t "~%--- X.509 Time Tests ---~%")
    (run-x509-time-tests check)
    (format t "~%--- End-to-End Tests ---~%")
    (run-e2e-tests check)
    (format t "~%--- Session Ticket Tests ---~%")
    (run-nst-tests check)
    (format t "~%--- Resumption Tests ---~%")
    (run-resumption-tests check)
    (format t "~%--- ChaCha20 Tests ---~%")
    (run-chacha-tests check)
    (run-stream-tests check)
    (format t "~%--- Client Auth Tests ---~%")
    (run-client-auth-tests check)
    (format t "~%--- HRR Tests ---~%")
    (run-hrr-tests check)
    (format t "~%--- Cross-version Tests ---~%")
    (run-cross-version-tests check)
    (multiple-value-bind (passed failed) (funcall get-results)
      (format t "~%=== Results: ~A passed, ~A failed ===~%" passed failed)
      (zerop failed))))
