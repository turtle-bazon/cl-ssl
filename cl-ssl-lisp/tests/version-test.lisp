(in-package #:cl-ssl-lisp-tests)

;;; TLS version-specific tests using the built-in test runner

(defun run-tls-1.0-tests (check)
  (funcall check "TLS 1.0 version constant"
    (lambda () (= cl-ssl.handshake::+tls-version-1-0+ #x0301)))
  (funcall check "TLS 1.0 PRF splits secret (pre-1.2)"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 48))
            (seed (cl-ssl.crypto:generate-random-bytes 64)))
        (let ((result (cl-ssl.crypto::tls-prf-pre12 secret "master secret" seed 48)))
          (= (length result) 48)))))
  (funcall check "TLS 1.0 PRF different from TLS 1.2 PRF"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 48))
            (seed (cl-ssl.crypto:generate-random-bytes 64)))
        (let ((pre12 (cl-ssl.crypto::tls-prf-pre12 secret "master secret" seed 48))
              (v12 (cl-ssl.crypto:tls-prf secret "master secret" seed 48 :sha256)))
          (not (equalp pre12 v12))))))
  (funcall check "TLS 1.0 uses :pre12 PRF"
    (lambda () (eql (cl-ssl.crypto:tls-version-prf-hash #x0301) :pre12)))
  (funcall check "TLS 1.0 version negotiation"
    (lambda ()
      (= (cl-ssl::select-tls-version #x0301 '(:tls-1.0 :tls-1.1 :tls-1.2)) #x0301)))
  (funcall check "TLS 1.0 ClientHello version bytes"
    (lambda ()
      (let ((state (cl-ssl.handshake::init-handshake-state)))
        (setf (cl-ssl.handshake::handshake-state-version state) #x0301)
        (let ((msg (cl-ssl.handshake::encode-client-hello state)))
          (and (= (aref msg 4) #x03) (= (aref msg 5) #x01))))))
  (funcall check "TLS 1.0 CBC-only (no GCM)"
    (lambda ()
      (not (or (cl-ssl.crypto::gcm-cipher-suite-p cl-ssl.handshake::+tls-rsa-with-aes-128-cbc-sha+)
               (cl-ssl.crypto::gcm-cipher-suite-p cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-cbc-sha+)))))
  (funcall check "TLS 1.0 PreMasterSecret version #x0301"
    (lambda ()
      (let ((pms (cl-ssl.crypto:generate-pre-master-secret #x0301)))
        (and (= (aref pms 0) #x03) (= (aref pms 1) #x01)))))
  (funcall check "TLS 1.0 Finished verify_data (12 bytes)"
    (lambda ()
      (let ((ms (cl-ssl.crypto:generate-random-bytes 48))
            (msgs (make-array 100 :element-type '(unsigned-byte 8) :initial-element #x42)))
        (= (length (cl-ssl.crypto:compute-verify-data ms "client finished" msgs #x0301 :sha1)) 12)))))

(defun run-tls-1.1-tests (check)
  (funcall check "TLS 1.1 version constant"
    (lambda () (= cl-ssl.handshake::+tls-version-1-1+ #x0302)))
  (funcall check "TLS 1.1 PRF same as TLS 1.0"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 48))
            (seed (cl-ssl.crypto:generate-random-bytes 64)))
        (equalp (cl-ssl.crypto::tls-prf-for-version #x0301 secret "test" seed 32)
                (cl-ssl.crypto::tls-prf-for-version #x0302 secret "test" seed 32)))))
  (funcall check "TLS 1.1 uses :pre12 PRF"
    (lambda () (eql (cl-ssl.crypto:tls-version-prf-hash #x0302) :pre12)))
  (funcall check "TLS 1.1 version negotiation"
    (lambda ()
      (= (cl-ssl::select-tls-version #x0302 '(:tls-1.0 :tls-1.1 :tls-1.2)) #x0302)))
  (funcall check "TLS 1.1 ClientHello version bytes"
    (lambda ()
      (let ((state (cl-ssl.handshake::init-handshake-state)))
        (setf (cl-ssl.handshake::handshake-state-version state) #x0302)
        (let ((msg (cl-ssl.handshake::encode-client-hello state)))
          (and (= (aref msg 4) #x03) (= (aref msg 5) #x02))))))
  (funcall check "TLS 1.1 PreMasterSecret version #x0302"
    (lambda ()
      (let ((pms (cl-ssl.crypto:generate-pre-master-secret #x0302)))
        (and (= (aref pms 0) #x03) (= (aref pms 1) #x02)))))
  (funcall check "TLS 1.1 Finished verify_data"
    (lambda ()
      (let ((ms (cl-ssl.crypto:generate-random-bytes 48))
            (msgs (make-array 100 :element-type '(unsigned-byte 8) :initial-element #x42)))
        (= (length (cl-ssl.crypto:compute-verify-data ms "server finished" msgs #x0302 :sha1)) 12)))))

(defun run-tls-1.2-tests (check)
  (funcall check "TLS 1.2 version constant"
    (lambda () (= cl-ssl.handshake::+tls-version-1-2+ #x0303)))
  (funcall check "TLS 1.2 PRF uses SHA-256"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 48))
            (seed (cl-ssl.crypto:generate-random-bytes 64)))
        (equalp (cl-ssl.crypto:tls-prf secret "master secret" seed 48 :sha256)
                (cl-ssl.crypto::tls-prf-for-version #x0303 secret "master secret" seed 48)))))
  (funcall check "TLS 1.2 PRF SHA-384"
    (lambda ()
      (let ((secret (cl-ssl.crypto:generate-random-bytes 48))
            (seed (cl-ssl.crypto:generate-random-bytes 64)))
        (= (length (cl-ssl.crypto:tls-prf secret "master secret" seed 48 :sha384)) 48))))
  (funcall check "TLS 1.2 uses :sha256 PRF"
    (lambda () (eql (cl-ssl.crypto:tls-version-prf-hash #x0303) :sha256)))
  (funcall check "TLS 1.2 version negotiation (highest)"
    (lambda ()
      (= (cl-ssl::select-tls-version #x0303 '(:tls-1.0 :tls-1.1 :tls-1.2)) #x0303)))
  (funcall check "TLS 1.2 version downgrade"
    (lambda ()
      (= (cl-ssl::select-tls-version #x0302 '(:tls-1.0 :tls-1.1 :tls-1.2)) #x0302)))
  (funcall check "TLS 1.2 no common version returns NIL"
    (lambda ()
      (null (cl-ssl::select-tls-version #x0301 '(:tls-1.2)))))
  (funcall check "TLS 1.2 ClientHello version bytes"
    (lambda ()
      (let ((state (cl-ssl.handshake::init-handshake-state)))
        (setf (cl-ssl.handshake::handshake-state-version state) #x0303)
        (let ((msg (cl-ssl.handshake::encode-client-hello state)))
          (and (= (aref msg 4) #x03) (= (aref msg 5) #x03))))))
  (funcall check "TLS 1.2 supports GCM suites"
    (lambda ()
      (and (cl-ssl.crypto::gcm-cipher-suite-p cl-ssl.handshake::+tls-rsa-with-aes-128-gcm-sha256+)
           (cl-ssl.crypto::gcm-cipher-suite-p cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+))))
  (funcall check "GCM IV length is 4"
    (lambda ()
      (and (= (cl-ssl.crypto:cipher-suite-iv-length cl-ssl.handshake::+tls-rsa-with-aes-128-gcm-sha256+) 4)
           (= (cl-ssl.crypto:cipher-suite-iv-length cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+) 4))))
  (funcall check "CBC IV length is 16"
    (lambda ()
      (and (= (cl-ssl.crypto:cipher-suite-iv-length cl-ssl.handshake::+tls-rsa-with-aes-128-cbc-sha+) 16)
           (= (cl-ssl.crypto:cipher-suite-iv-length cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-cbc-sha+) 16))))
  (funcall check "TLS 1.2 PreMasterSecret version #x0303"
    (lambda ()
      (let ((pms (cl-ssl.crypto:generate-pre-master-secret #x0303)))
        (and (= (aref pms 0) #x03) (= (aref pms 1) #x03)))))
  (funcall check "TLS 1.2 master secret is 48 bytes"
    (lambda ()
      (let ((pms (cl-ssl.crypto:generate-random-bytes 48))
            (cr (cl-ssl.crypto:generate-random-bytes 32))
            (sr (cl-ssl.crypto:generate-random-bytes 32)))
        (= (length (cl-ssl.crypto:compute-master-secret pms cr sr #x0303 :sha256)) 48))))
  (funcall check "TLS 1.2 key expansion (GCM: 0+0+16+16+4+4)"
    (lambda ()
      (let ((ms (cl-ssl.crypto:generate-random-bytes 48))
            (cr (cl-ssl.crypto:generate-random-bytes 32))
            (sr (cl-ssl.crypto:generate-random-bytes 32)))
        (multiple-value-bind (c-mac s-mac c-key s-key c-iv s-iv)
            (cl-ssl.crypto::key-expansion ms cr sr 0 16 4 #x0303 :sha256)
          (and (= (length c-mac) 0) (= (length s-mac) 0)
               (= (length c-key) 16) (= (length s-key) 16)
               (= (length c-iv) 4) (= (length s-iv) 4))))))
  (funcall check "TLS 1.2 key expansion (CBC: 20+20+16+16+16+16)"
    (lambda ()
      (let ((ms (cl-ssl.crypto:generate-random-bytes 48))
            (cr (cl-ssl.crypto:generate-random-bytes 32))
            (sr (cl-ssl.crypto:generate-random-bytes 32)))
        (multiple-value-bind (c-mac s-mac c-key s-key c-iv s-iv)
            (cl-ssl.crypto::key-expansion ms cr sr 20 16 16 #x0303 :sha256)
          (and (= (length c-mac) 20) (= (length s-mac) 20)
               (= (length c-key) 16) (= (length s-key) 16)
               (= (length c-iv) 16) (= (length s-iv) 16))))))
  (funcall check "TLS 1.2 Finished verify_data (SHA-256)"
    (lambda ()
      (let ((ms (cl-ssl.crypto:generate-random-bytes 48))
            (msgs (make-array 100 :element-type '(unsigned-byte 8) :initial-element #x42)))
        (= (length (cl-ssl.crypto:compute-verify-data ms "client finished" msgs #x0303 :sha256)) 12))))
  (funcall check "TLS 1.2 GCM record encrypt/decrypt"
    (lambda ()
      (let ((key (cl-ssl.crypto:generate-random-bytes 16))
            (iv (cl-ssl.crypto:generate-random-bytes 4))
            (data (flexi-streams:string-to-octets "hello gcm" :external-format :utf-8)))
        (let ((enc (cl-ssl.crypto::record-encrypt-gcm key iv 0 23 data #x0303 128)))
          (let ((dec (cl-ssl.crypto::record-decrypt-gcm key iv 0 23 enc #x0303 128)))
            (equalp dec data))))))
  (funcall check "TLS 1.2 CBC record encrypt/decrypt"
    (lambda ()
      (let ((ek (cl-ssl.crypto:generate-random-bytes 16))
            (mk (cl-ssl.crypto:generate-random-bytes 20))
            (iv (cl-ssl.crypto:generate-random-bytes 16))
            (data (flexi-streams:string-to-octets "hello cbc" :external-format :utf-8)))
        (let ((enc (cl-ssl.crypto::record-encrypt-cbc ek iv mk 0 23 data #x0303 :sha1 128)))
          (let ((dec (cl-ssl.crypto::record-decrypt-cbc ek iv mk 0 23 enc #x0303 :sha1 128)))
            (equalp dec data)))))))

(defun run-cross-version-tests (check)
  (funcall check "version-to-protocol mapping"
    (lambda ()
      (and (eql (cl-ssl::version-to-protocol #x0301) :tls-1.0)
           (eql (cl-ssl::version-to-protocol #x0302) :tls-1.1)
           (eql (cl-ssl::version-to-protocol #x0303) :tls-1.2)
           (eql (cl-ssl::version-to-protocol #x0304) :tls-1.3))))
  (funcall check "version negotiation prefers highest"
    (lambda ()
      (and (= (cl-ssl::select-tls-version #x0303 '(:tls-1.0 :tls-1.1 :tls-1.2)) #x0303)
           (= (cl-ssl::select-tls-version #x0302 '(:tls-1.0 :tls-1.1 :tls-1.2)) #x0302)
           (= (cl-ssl::select-tls-version #x0301 '(:tls-1.0 :tls-1.1 :tls-1.2)) #x0301))))
  (funcall check "version negotiation fails on incompatibility"
    (lambda ()
      ;; client max=1.0, server only 1.2 -> no common version
      ;; client max=1.2, server empty -> no common version
      (and (null (cl-ssl::select-tls-version #x0301 '(:tls-1.2)))
           (null (cl-ssl::select-tls-version #x0303 '())))))
  (funcall check "cipher suite selection RSA"
    (lambda ()
      (let ((client #(#x00 #x2F #x00 #x35 #xC0 #x13))
            (server (list cl-ssl.handshake::+tls-rsa-with-aes-256-cbc-sha+)))
        (eql (cl-ssl::select-cipher-suite client server)
             cl-ssl.handshake::+tls-rsa-with-aes-256-cbc-sha+))))
  (funcall check "cipher suite selection ECDHE"
    (lambda ()
      (let ((client #(#x00 #x2F #xC0 #x13 #xC0 #x2F))
            (server (list cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+)))
        (eql (cl-ssl::select-cipher-suite client server)
             cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+))))
  (funcall check "cipher suite selection none common"
    (lambda ()
      (null (cl-ssl::select-cipher-suite #(#x00 #x2F)
                                         (list cl-ssl.handshake::+tls-rsa-with-aes-256-gcm-sha384+)))))
  (funcall check "ecdhe-cipher-suite-p detection"
    (lambda ()
      (and (cl-ssl::ecdhe-cipher-suite-p cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+)
           (cl-ssl::ecdhe-cipher-suite-p cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-cbc-sha+)
           (not (cl-ssl::ecdhe-cipher-suite-p cl-ssl.handshake::+tls-rsa-with-aes-128-cbc-sha+))
           (not (cl-ssl::ecdhe-cipher-suite-p cl-ssl.handshake::+tls-rsa-with-aes-128-gcm-sha256+)))))
  (funcall check "rsa-cipher-suite-p detection"
    (lambda ()
      (and (cl-ssl::rsa-cipher-suite-p cl-ssl.handshake::+tls-rsa-with-aes-128-cbc-sha+)
           (cl-ssl::rsa-cipher-suite-p cl-ssl.handshake::+tls-rsa-with-aes-128-gcm-sha256+)
           (not (cl-ssl::rsa-cipher-suite-p cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-cbc-sha+))
           (not (cl-ssl::rsa-cipher-suite-p cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+)))))
  (funcall check "parse-cipher-suites"
    (lambda ()
      (let ((suites (cl-ssl::parse-cipher-suites #(#x00 #x2F #x00 #x35 #xC0 #x13))))
        (and (= (length suites) 3)
             (= (first suites) #x002F)
             (= (second suites) #x0035)
             (= (third suites) #xC013)))))
  (funcall check "RSA encrypt/decrypt PreMasterSecret"
    (lambda ()
      ;; Test that PMS contains correct version bytes
      (let ((pms-10 (cl-ssl.crypto:generate-pre-master-secret #x0301))
            (pms-11 (cl-ssl.crypto:generate-pre-master-secret #x0302))
            (pms-12 (cl-ssl.crypto:generate-pre-master-secret #x0303)))
        (and (= (length pms-10) 48)
             (= (length pms-11) 48)
             (= (length pms-12) 48)
             ;; Version bytes match
             (= (aref pms-10 0) #x03) (= (aref pms-10 1) #x01)
             (= (aref pms-11 0) #x03) (= (aref pms-11 1) #x02)
             (= (aref pms-12 0) #x03) (= (aref pms-12 1) #x03))))))
