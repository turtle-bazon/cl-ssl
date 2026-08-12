(in-package #:cl-ssl-tests)

(def-suite handshake-suite
  :description "TLS handshake tests")

(in-suite handshake-suite)

(test encode-client-hello
  "Test ClientHello encoding"
  (let ((state (cl-ssl.handshake::init-handshake-state)))
    (let ((msg (cl-ssl.handshake::encode-client-hello state)))
      (is (> (length msg) 4))
      ;; Check message type
      (is (= (aref msg 0) cl-ssl.handshake::+handshake-client-hello+))
      ;; Check length
      (let ((len (logior (ash (aref msg 1) 16)
                         (ash (aref msg 2) 8)
                         (aref msg 3))))
        (is (= (+ 4 len) (length msg)))))))

(test encode-server-hello
  "Test ServerHello encoding"
  (let ((state (cl-ssl.handshake::init-handshake-state))
        (cl-ssl.handshake::*tls-version-1-2+* cl-ssl.record::+tls-version-1-2+))
    (setf (cl-ssl.handshake::handshake-state-cipher-suite state)
          cl-ssl.handshake::+tls-ecdhe-rsa-with-aes-128-gcm-sha256+)
    (setf (cl-ssl.handshake::handshake-state-server-random state)
          (cl-ssl.crypto:generate-random-bytes 32))
    (let ((msg (cl-ssl.handshake::encode-server-hello state)))
      (is (> (length msg) 4))
      (is (= (aref msg 0) cl-ssl.handshake::+handshake-server-hello+)))))

(test encode-server-hello-done
  "Test ServerHelloDone encoding"
  (let ((msg (cl-ssl.handshake::encode-server-hello-done)))
    (is (= (aref msg 0) cl-ssl.handshake::+handshake-server-hello-done+))
    (is (= (logior (ash (aref msg 1) 16)
                   (ash (aref msg 2) 8)
                   (aref msg 3))
           0))))

(test encode-change-cipher-spec
  "Test ChangeCipherSpec encoding"
  (let ((msg (cl-ssl.handshake::encode-change-cipher-spec)))
    (is (= (length msg) 6))
    (is (= (aref msg 0) #x14))  ;; ChangeCipherSpec type
    (is (= (aref msg 5) #x01))))  ;; CCS message

(test handshake-state-init
  "Test handshake state initialization"
  (let ((state (cl-ssl.handshake::init-handshake-state)))
    (is (eql (cl-ssl.handshake::handshake-state-state state) :init))
    (is (= (length (cl-ssl.handshake::handshake-state-client-random state)) 32))
    (is (not (cl-ssl.handshake::handshake-state-server-random state)))))
