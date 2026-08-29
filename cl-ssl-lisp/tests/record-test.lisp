(in-package #:cl-ssl-lisp-tests)

(def-suite record-suite
  :description "TLS record layer tests")

(in-suite record-suite)

(test encode-decode-record
  "Test TLS record encoding/decoding"
  (let ((payload (cl-ssl.crypto:generate-random-bytes 100))
        (record (cl-ssl.record::make-tls-record
                 :content-type cl-ssl.record::+content-application-data+
                 :version cl-ssl.record::+tls-version-1-2+
                 :length 100
                 :payload (cl-ssl.crypto:generate-random-bytes 100))))
    ;; Encode
    (let ((encoded (cl-ssl.record::encode-record record)))
      (is (= (length encoded) 105))  ;; 5 header + 100 payload
      ;; Check header
      (is (= (aref encoded 0) cl-ssl.record::+content-application-data+))
      (is (= (aref encoded 1) #x03))  ;; Version major
      (is (= (aref encoded 2) #x03))  ;; Version minor
      (is (= (logior (ash (aref encoded 3) 8) (aref encoded 4)) 100)))))

(test record-header-size
  "Test record header is 5 bytes"
  (let ((record (cl-ssl.record::make-tls-record
                 :content-type cl-ssl.record::+content-handshake+
                 :version cl-ssl.record::+tls-version-1-2+
                 :length 0
                 :payload #())))
    (let ((encoded (cl-ssl.record::encode-record record)))
      (is (= (length encoded) 5)))))

(test record-types
  "Test different content types"
  (dolist (type (list cl-ssl.record::+content-change-cipher-spec+
                     cl-ssl.record::+content-alert+
                     cl-ssl.record::+content-handshake+
                     cl-ssl.record::+content-application-data+))
    (let ((record (cl-ssl.record::make-tls-record
                   :content-type type
                   :version cl-ssl.record::+tls-version-1-2+
                   :length 0
                   :payload #())))
      (let ((encoded (cl-ssl.record::encode-record record)))
        (is (= (aref encoded 0) type))))))
